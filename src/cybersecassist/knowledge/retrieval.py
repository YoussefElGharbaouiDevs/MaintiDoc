"""Index persistants Qdrant et sélection des preuves pour le manuel actif."""
import hashlib
import io
import json
import gc
import os
from pathlib import Path
from cybersecassist.security.vault import WrongKeyError, seal, unseal
from cybersecassist.settings import reranker_name, use_local_models
import re
import threading
import uuid
from collections import defaultdict

from PIL import Image
from qdrant_client import QdrantClient, models


TEXT_COLLECTION, IMAGE_COLLECTION = "cybersec_text", "cybersec_image"
# Révision Hugging Face de BAAI/bge-m3 dont provient sparse_linear.pt (SHA-256 45c93804…5ad9).
BGE_M3_REVISION = "5617a9f61b028005a4858fdac845db406aefb181"

class Encoders:
    """Keep one transformer resident so retrieval can share RAM with local generation."""
    def __init__(self):
        self.name = None
        self.model = None

    def release(self):
        self.model = self.name = None
        gc.collect()

    def load(self, name, rerank=False):
        if self.name != name:
            use_local_models()
            from sentence_transformers import CrossEncoder, SentenceTransformer
            self.release()
            loader = CrossEncoder if rerank else SentenceTransformer
            self.model = loader(name, device="cpu")
            self.name = name
        return self.model

    @property
    def text(self):
        return self.load("BAAI/bge-m3")

    def hybrid(self, texts, max_length=1024, batch_size=8):
        """BGE-M3 dense (CLS normalisé) et sparse (poids lexicaux appris) en une seule passe."""
        import torch
        model, head = self.text, self._sparse_head()
        tokenizer, transformer = model.tokenizer, model[0].auto_model
        special = set(tokenizer.all_special_ids)
        results = []
        for offset in range(0, len(texts), batch_size):
            tokens = tokenizer(texts[offset:offset + batch_size], padding=True, truncation=True,
                               max_length=max_length, return_tensors="pt")
            with torch.inference_mode():
                hidden = transformer(**tokens).last_hidden_state
                dense = torch.nn.functional.normalize(hidden[:, 0], dim=-1)
                weights = torch.relu(head(hidden)).squeeze(-1)
            for row in range(len(dense)):
                sparse = {}
                for token, weight, keep in zip(tokens["input_ids"][row].tolist(), weights[row].tolist(),
                                               tokens["attention_mask"][row].tolist()):
                    if keep and weight > 0 and token not in special:
                        sparse[token] = max(sparse.get(token, 0.0), weight)
                results.append((dense[row].numpy(), sparse))
        return results

    def _sparse_head(self):
        if getattr(self, "_head", None) is None:
            import torch
            from huggingface_hub import hf_hub_download
            path = hf_hub_download("BAAI/bge-m3", "sparse_linear.pt", revision=BGE_M3_REVISION)
            state = torch.load(path, map_location="cpu", weights_only=True)
            head = torch.nn.Linear(state["weight"].shape[1], 1)
            head.load_state_dict(state)
            self._head = head.eval()
        return self._head

    @property
    def visual(self):
        return self.load("sentence-transformers/clip-ViT-B-32")

    @property
    def visual_text(self):
        return self.load("sentence-transformers/clip-ViT-B-32-multilingual-v1")

    @property
    def reranker(self):
        return self.load(reranker_name(), rerank=True)


def text_elements(texts, tables):
    for item in texts:
        content = item["text"]
        for offset in range(0, len(content), 1000):
            yield {**item, "id": f"{item['id']}-{offset}", "text": content[offset:offset+1200]}
            if offset + 1200 >= len(content):
                break
    for table in tables:
        header, *rows = table["rows"]
        for index, row in enumerate(rows or [header], 1):
            values = [f"{label}: {value}" for label, value in zip(header, row)]
            yield {**table, "id": f"{table['id']}-R{index}", "text": " | ".join(values)}


def revision_key(name, sha, ocr, group):
    # Bump this version when chunking, OCR settings, or the embedding models change.
    return hashlib.sha256(json.dumps(["v4", group, name, sha, ocr]).encode()).hexdigest()


def version_filter(version):
    return models.Filter(must=[models.FieldCondition(key="version", match=models.MatchValue(value=version))])


class SearchIndex:
    def __init__(self, path, encoders=None, url=None):
        self.directory = Path(path).resolve().parent
        self.db = QdrantClient(url=url, api_key=os.getenv("QDRANT_API_KEY")) if url else QdrantClient(path=str(path))
        self.models = encoders or Encoders()
        self.lock = threading.RLock()

    def _store(self, collection, version, records, visual):
        if not records:
            return
        exists = self.db.collection_exists(collection)
        if exists and self.db.count(collection, count_filter=version_filter(version)).count == len(records):
            points, _ = self.db.scroll(collection, scroll_filter=version_filter(version), limit=1, with_payload=True)
            try:
                [unseal(self.directory, p.payload["record"], legacy=False) for p in points]
                return
            except WrongKeyError:
                pass  # Index copié depuis une autre machine : réécrit avec la clé active.
        encoder = self.models.visual if visual else self.models.text
        for offset in range(0, len(records), 12):
            batch = records[offset:offset+12]
            inputs = ([Image.open(io.BytesIO(r["bytes"])).convert("RGB") for r in batch] if visual
                      else [r["text"] for r in batch])
            vectors = encoder.encode(inputs, normalize_embeddings=True, show_progress_bar=False)
            if not exists:
                self.db.create_collection(collection, vectors_config=models.VectorParams(
                    size=len(vectors[0]), distance=models.Distance.COSINE))
                exists = True
            points = []
            for record, vector in zip(batch, vectors):
                payload = {k: v for k, v in record.items() if k not in ("bytes", "rows")}
                payload = {"version": version, "record": seal(self.directory, json.dumps(payload).encode()).decode()}
                point_id = uuid.uuid5(uuid.NAMESPACE_URL, version + "/" + record["id"])
                points.append(models.PointStruct(id=str(point_id), vector=vector.tolist(), payload=payload))
            self.db.upsert(collection, points, wait=True)

    def ensure(self, version, texts, tables, images):
        with self.lock:
            self._store(TEXT_COLLECTION, version, list(text_elements(texts, tables)), False)
            self._store(IMAGE_COLLECTION, version, images, True)

    def _hits(self, collection, vector, version, limit):
        hits = self.db.query_points(collection, query=vector.tolist(), query_filter=version_filter(version),
                                    limit=limit, with_payload=True).points
        return [json.loads(unseal(self.directory, h.payload["record"], legacy=False)) for h in hits]

    def search(self, version, question, visual_query, photo, images, page_limit, image_limit, attempt=1, exclude=()):
        limit = 10 * attempt
        with self.lock:
            texts = []
            if self.db.collection_exists(TEXT_COLLECTION):
                vector = self.models.text.encode([question], normalize_embeddings=True)[0]
                texts = [r for r in self._hits(TEXT_COLLECTION, vector, version, limit) if r["id"] not in exclude]
            if texts:
                scores = self.models.reranker.predict([(question, r["text"]) for r in texts])
                texts = [r for _, r in sorted(zip(scores, texts), key=lambda pair: -float(pair[0]))]
            visual_lists = []
            queries = [visual_query.strip() or question]
            if photo:
                queries.append(Image.open(io.BytesIO(photo)).convert("RGB"))
            if images:
                for query in queries:
                    encoder = self.models.visual_text if isinstance(query, str) else self.models.visual
                    vector = encoder.encode([query], normalize_embeddings=True)[0]
                    visual_lists.append(self._hits(IMAGE_COLLECTION, vector, version, limit))
        identifiers = set(re.findall(r"\b[A-Z]+(?:-[A-Z0-9]+)+\b", question.upper()))
        exact_rows = [r for r in texts if r["type"] == "tableau" and
                      r["text"].split(" | ", 1)[0].partition(":")[2].strip().upper() in identifiers]
        return select_evidence(texts, visual_lists, images, page_limit, image_limit, exact_rows)


def select_evidence(texts, visual_lists, images, page_limit, image_limit, exact_rows=()):
    scores = defaultdict(float)
    for branch in [texts, exact_rows, *visual_lists]:
        seen = set()
        for rank, record in enumerate(branch, 1):
            page = record["page"]
            if page not in seen:
                scores[page] += 1 / (60 + rank)
                seen.add(page)
    pages = sorted(scores, key=scores.get, reverse=True)[:page_limit]
    evidence = []
    # Round-robin among the best pages so a long first page cannot consume the context.
    exact_ids = {r["id"] for r in exact_rows}
    ordered_texts = [*exact_rows, *(r for r in texts if r["id"] not in exact_ids)]
    per_page = [[r for r in ordered_texts if r["page"] == p][:3] for p in pages]
    for position in range(3):
        for group in per_page:
            if position < len(group) and len(evidence) < 7:
                evidence.append(group[position])
    originals = {r["id"]: r for r in images}
    image_ranks = defaultdict(float)
    for branch in visual_lists:
        for rank, item in enumerate(branch, 1):
            if item["page"] in pages:
                image_ranks[item["id"]] += 1 / (60 + rank)
    def figure_score(key):
        return image_ranks[key] + scores[originals[key]["page"]]

    selected = [originals[key] for key in sorted(image_ranks, key=figure_score, reverse=True)[:image_limit]]
    evidence.extend({k: v for k, v in r.items() if k != "bytes"} for r in selected)
    return {"pages": [{"page": p, "rrf": scores[p]} for p in pages], "evidence": evidence,
            "images": selected}
