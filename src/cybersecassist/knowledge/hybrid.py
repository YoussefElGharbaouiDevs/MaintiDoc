"""Index hybride du corpus : BGE-M3 dense + sparse fusionnés par RRF, CLIP pour les figures, reranker.

Contrairement à SearchIndex (un manuel téléversé à la fois), cet index couvre toutes les sources
ingérées et filtre par groupes autorisés. Une source est réindexée quand son ingestion change.
"""
import argparse
import hashlib
import io
import json
import os
import re
import threading
import uuid
from collections import Counter, defaultdict
from itertools import chain, zip_longest
from pathlib import Path

from PIL import Image
from qdrant_client import QdrantClient, models

from cybersecassist.knowledge.ingest import ingested_dir, read_chunks
from cybersecassist.knowledge.retrieval import Encoders
from cybersecassist.security.vault import WrongKeyError, seal, unseal
from cybersecassist.settings import data_dir, qdrant_url

CORPUS_COLLECTION, FIGURE_COLLECTION = "cybersec_corpus", "cybersec_figures"
INDEX_VERSION = "h1"  # À incrémenter quand le texte encodé ou les modèles changent.
PUBLIC_GROUP = "all"
ATTACK_TYPES = ["technique", "mitigation", "detection"]
ATTACK_ID = re.compile(r"\b(?:T\d{4}(?:\.\d{3})?|M1\d{3})\b", re.IGNORECASE)
BATCH = 16
# Un récit (« j’ai cliqué sur… ») est mal classé par le reranker, entraîné sur des questions générales : ce préfixe
# le rapproche du vocabulaire des procédures, en anglais comme les guides (mesures : conception §6).
INCIDENT_PREFIX = "Incident response steps: isolate the affected system, contain, reset credentials, report. "
# Situations où ces étapes générales éloignent du bon passage (constaté sur des captures le 2026-12-24).
FOCUS_PREFIXES = {
    # Message suspect seulement reçu : signaler, et non nettoyer un poste sain.
    "received": "Report a suspicious message without clicking: how users recognize and report phishing emails to the security team. ",
    "ransomware": "Ransomware response checklist: determine which systems were impacted by ransomware and immediately isolate them. ",
    # Mot de passe donné ou volé : réinitialiser le compte, et non isoler le réseau.
    "account": "Compromised user account after phishing: reset the password of the affected account, re-provision the account, audit its access and report it. ",
}


def embed_text(chunk):
    """Texte encodé : titre et section donnent le contexte que le fragment seul n’a pas."""
    if chunk["text"].startswith(chunk["section"]):
        return f"{chunk['title']}\n\n{chunk['text']}"
    return f"{chunk['title']} › {chunk['section']}\n\n{chunk['text']}"


def revision_of(state):
    return hashlib.sha256(f"{INDEX_VERSION}/{state['chunks_sha256']}".encode()).hexdigest()[:16]


def _match(key, values):
    return models.FieldCondition(key=key, match=models.MatchAny(any=list(values)))


class CorpusIndex:
    def __init__(self, path=None, encoders=None, url=None, ingested=None):
        path = Path(path or data_dir() / "corpus_qdrant").resolve()
        self.ingested = Path(ingested or ingested_dir())
        self.directory = path.parent
        self.db = QdrantClient(url=url, api_key=os.getenv("QDRANT_API_KEY")) if url else QdrantClient(path=str(path))
        self.models = encoders or Encoders()
        self.lock = threading.RLock()

    # ------------------------------------------------------------ indexation

    def _ensure_collections(self, dense_size=None, image_size=None):
        if dense_size and not self.db.collection_exists(CORPUS_COLLECTION):
            self.db.create_collection(
                CORPUS_COLLECTION,
                vectors_config={"dense": models.VectorParams(size=dense_size, distance=models.Distance.COSINE)},
                sparse_vectors_config={"sparse": models.SparseVectorParams()})
        if image_size and not self.db.collection_exists(FIGURE_COLLECTION):
            self.db.create_collection(FIGURE_COLLECTION, vectors_config=models.VectorParams(
                size=image_size, distance=models.Distance.COSINE))

    def _payload(self, chunk, revision):
        record = seal(self.directory, json.dumps(chunk, ensure_ascii=False).encode()).decode()
        return {"source_id": chunk["source_id"], "revision": revision, "groups": chunk["groups"],
                "type": chunk["type"], "attack_id": (chunk.get("attack_id") or "").upper(), "record": record}

    def _count(self, collection, source_id, revision):
        if not self.db.collection_exists(collection):
            return 0
        return self.db.count(collection, count_filter=models.Filter(
            must=[_match("source_id", [source_id]), _match("revision", [revision])])).count

    def _readable(self, collection, source_id, revision):
        """Faux si l’index vient d’une autre machine : les fragments sont chiffrés avec une autre clé."""
        if not self.db.collection_exists(collection):
            return True
        points, _ = self.db.scroll(collection, scroll_filter=models.Filter(
            must=[_match("source_id", [source_id]), _match("revision", [revision])]), limit=1, with_payload=True)
        try:
            self._records(points)
        except WrongKeyError:
            return False
        return True

    def _drop_other_revisions(self, collection, source_id, revision):
        if self.db.collection_exists(collection):
            self.db.delete(collection, points_selector=models.FilterSelector(filter=models.Filter(
                must=[_match("source_id", [source_id])], must_not=[_match("revision", [revision])])))

    @staticmethod
    def _point_id(chunk, revision):
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{revision}/{chunk['id']}"))

    def _known_points(self, collection, source_id, revision):
        """Points déjà écrits pour cette révision : une indexation interrompue reprend où elle s’est arrêtée."""
        if not self.db.collection_exists(collection) or not self._readable(collection, source_id, revision):
            return set()
        found, offset = set(), None
        while True:
            points, offset = self.db.scroll(collection, scroll_filter=models.Filter(
                must=[_match("source_id", [source_id]), _match("revision", [revision])]), limit=1000, offset=offset, with_payload=False)
            found.update(str(p.id) for p in points)
            if offset is None:
                return found

    def _index_texts(self, chunks, revision, progress):
        known = self._known_points(CORPUS_COLLECTION, chunks[0]["source_id"], revision) if chunks else set()
        for offset in range(0, len(chunks), BATCH):
            batch = [c for c in chunks[offset:offset + BATCH] if self._point_id(c, revision) not in known]
            if not batch:
                progress(min(offset + BATCH, len(chunks)), len(chunks))
                continue
            vectors = self.models.hybrid([embed_text(c) for c in batch])
            self._ensure_collections(dense_size=len(vectors[0][0]))
            points = [models.PointStruct(
                id=self._point_id(chunk, revision),
                vector={"dense": dense.tolist(),
                        "sparse": models.SparseVector(indices=list(sparse), values=list(sparse.values()))},
                payload=self._payload(chunk, revision)) for chunk, (dense, sparse) in zip(batch, vectors)]
            self.db.upsert(CORPUS_COLLECTION, points, wait=True)
            progress(min(offset + BATCH, len(chunks)), len(chunks))

    def _index_figures(self, figures, folder, revision):
        for offset in range(0, len(figures), BATCH):
            batch = figures[offset:offset + BATCH]
            pictures = [Image.open(folder / "images" / f["image"]).convert("RGB") for f in batch]
            vectors = self.models.visual.encode(pictures, normalize_embeddings=True, show_progress_bar=False)
            self._ensure_collections(image_size=len(vectors[0]))
            self.db.upsert(FIGURE_COLLECTION, [models.PointStruct(
                id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{revision}/{f['id']}")), vector=vector.tolist(),
                payload=self._payload(f, revision)) for f, vector in zip(batch, vectors)], wait=True)

    def sync(self, only=None, progress=lambda source_id, done, total: None):
        """Aligne l’index sur data/ingested : ajoute les nouvelles révisions, retire les anciennes et les sources disparues."""
        ingested = self.ingested
        report, present = {}, set()
        with self.lock:
            for state_file in sorted(ingested.glob("*/state.json")):
                folder = state_file.parent
                source_id = folder.name
                present.add(source_id)
                if only and source_id not in only:
                    continue
                revision = revision_of(json.loads(state_file.read_text(encoding="utf-8")))
                chunks = read_chunks(source_id, ingested)
                texts = [c for c in chunks if c["type"] != "image"]
                figures = [c for c in chunks if c["type"] == "image"]
                done = (self._count(CORPUS_COLLECTION, source_id, revision) == len(texts)
                        and self._count(FIGURE_COLLECTION, source_id, revision) == len(figures)
                        and all(self._readable(c, source_id, revision) for c in (CORPUS_COLLECTION, FIGURE_COLLECTION)))
                if not done:
                    self._index_texts(texts, revision, lambda d, t, s=source_id: progress(s, d, t))
                    self._index_figures(figures, folder, revision)
                for collection in (CORPUS_COLLECTION, FIGURE_COLLECTION):
                    self._drop_other_revisions(collection, source_id, revision)
                report[source_id] = {"status": "up to date" if done else "indexed",
                                     "texts": len(texts), "figures": len(figures)}
            if not only:
                for collection in (CORPUS_COLLECTION, FIGURE_COLLECTION):
                    if self.db.collection_exists(collection):
                        self.db.delete(collection, points_selector=models.FilterSelector(filter=models.Filter(
                            must_not=[_match("source_id", sorted(present) or ["-"])])))
        return report

    # ------------------------------------------------------------ recherche

    def _records(self, points):
        return [json.loads(unseal(self.directory, p.payload["record"], legacy=False)) for p in points]

    def _filter(self, groups, sources, types=None, exclude_types=None):
        conditions = [_match("groups", sorted(set(groups) | {PUBLIC_GROUP}))]
        if sources:
            conditions.append(_match("source_id", sources))
        if types:
            conditions.append(_match("type", types))
        return models.Filter(must=conditions, must_not=[_match("type", exclude_types)] if exclude_types else None)

    def _fused(self, dense, sparse, where, limit):
        return self.db.query_points(CORPUS_COLLECTION, prefetch=[
            models.Prefetch(query=dense.tolist(), using="dense", filter=where, limit=limit),
            models.Prefetch(query=models.SparseVector(indices=list(sparse), values=list(sparse.values())),
                            using="sparse", filter=where, limit=limit)],
            query=models.FusionQuery(fusion=models.Fusion.RRF), query_filter=where, limit=limit,
            with_payload=True).points

    def candidates(self, question, groups, sources=None, limit=30, guides_only=False):
        """Candidats fusionnés (dense + sparse par RRF), précédés des fiches ATT&CK citées par identifiant.

        ATT&CK représente les trois quarts du corpus : les guides (procédures) et ATT&CK (techniques)
        forment deux réserves séparées, pour que les procédures restent parmi les candidats.
        """
        if not self.db.collection_exists(CORPUS_COLLECTION):
            return []
        where = self._filter(groups, sources)
        dense, sparse = self.models.hybrid([question])[0]
        fused = self._fused(dense, sparse, self._filter(groups, sources, exclude_types=ATTACK_TYPES), limit)
        if not guides_only:
            fused = fused + self._fused(dense, sparse, self._filter(groups, sources, types=ATTACK_TYPES), limit // 2)
        exact = []
        identifiers = sorted({i.upper() for i in ATTACK_ID.findall(question)})
        if identifiers:
            exact, _ = self.db.scroll(CORPUS_COLLECTION, scroll_filter=models.Filter(
                must=[*where.must, _match("attack_id", identifiers)]), limit=8 * len(identifiers), with_payload=True)
        seen, merged = set(), []
        for record in self._records(exact) + self._records(fused):
            if record["id"] not in seen:
                seen.add(record["id"])
                merged.append(record)
        return merged

    def search(self, question, groups, sources=None, limit=7, attempt=1, visual_query="", photo=None,
               image_limit=2, per_section=2, per_source=4, incident=False, focus="", exclude=()):
        """incident : événement en cours, donc procédures des guides seulement (plus les fiches ATT&CK citées).
        focus : avec incident, situation de FOCUS_PREFIXES, qui remplace le préfixe général.
        exclude : passages déjà cités puis écartés par la vérification, à remplacer au second essai."""
        query = FOCUS_PREFIXES.get(focus, INCIDENT_PREFIX) + question if incident else question
        with self.lock:
            records = self.candidates(query, groups, sources, limit=30 * attempt, guides_only=incident)
            records = [r for r in records if r["id"] not in exclude]
            cited = {i.upper() for i in ATTACK_ID.findall(question)}
            by_identifier = defaultdict(list)
            for record in sorted((r for r in records if (r.get("attack_id") or "").upper() in cited),
                                 key=lambda r: (r["attack_id"], ATTACK_TYPES.index(r["type"]), r["id"])):
                by_identifier[record["attack_id"]].append(record)
            # Tour à tour : une comparaison de deux techniques montre les deux, et non quatre passages de la première.
            exact = [r for r in chain.from_iterable(zip_longest(*by_identifier.values())) if r]
            source_cap = max(per_source, min(len(by_identifier), limit))
            others = [r for r in records if r not in exact]
            # Les fiches d’un identifiant cité restent en tête ; le reranker classe seul le reste : l’ordre des
            # candidats met toujours les guides avant ATT&CK, donc le fusionner pénalisait ATT&CK (conception §12).
            scores = self.models.reranker.predict([(query, embed_text(r)[:2000]) for r in others]) if others else []
            ranked = exact + [r for _, r in sorted(zip(scores, others), key=lambda pair: -float(pair[0]))]
            evidence, per, by_source = [], Counter(), Counter()
            for record in ranked:  # Diversité : plafonds par section et par source.
                key = (record["source_id"], record["section"])
                cap = 4 if record in exact else per_section
                if per[key] < cap and by_source[record["source_id"]] < source_cap:
                    per[key] += 1
                    by_source[record["source_id"]] += 1
                    evidence.append(record)
                if len(evidence) == limit:
                    break
            images = self._figures(question, visual_query, photo, groups, sources, evidence, image_limit, exclude)
        for record in evidence:
            record["document"] = record["title"]
        return {"evidence": evidence, "images": images,
                "sections": list(dict.fromkeys(f"{r['title']} › {r['section']}" for r in evidence))}

    def _figures(self, question, visual_query, photo, groups, sources, evidence, image_limit, exclude=()):
        if not image_limit or not self.db.collection_exists(FIGURE_COLLECTION):
            return []
        sections = {(r["source_id"], r["section"]) for r in evidence}
        where = self._filter(groups, sources)
        queries = [(self.models.visual_text, visual_query.strip() or question)]
        if photo:
            queries.append((self.models.visual, Image.open(io.BytesIO(photo)).convert("RGB")))
        chosen = {}
        for encoder, query in queries:
            vector = encoder.encode([query], normalize_embeddings=True)[0]
            points = self.db.query_points(FIGURE_COLLECTION, query=vector.tolist(), query_filter=where,
                                          limit=10, with_payload=True).points
            for record in self._records(points):
                # Une figure n’accompagne la réponse que si sa section est parmi les preuves, même avec une photo :
                # sinon un logo ou une couverture proche de la capture serait transmis au modèle.
                if record["id"] not in exclude and (record["source_id"], record["section"]) in sections:
                    chosen.setdefault(record["id"], record)
        figures = list(chosen.values())[:image_limit]
        for figure in figures:
            figure["document"] = figure["title"]
            path = self.ingested / figure["source_id"] / "images" / figure["image"]
            figure["bytes"] = path.read_bytes() if path.is_file() else b""
        return [f for f in figures if f["bytes"]]


def main():
    parser = argparse.ArgumentParser(description="Index hybride du corpus CyberSecAssist.")
    commands = parser.add_subparsers(dest="command", required=True)
    sync = commands.add_parser("sync", help="indexer les sources ingérées")
    sync.add_argument("--only", nargs="+", metavar="ID")
    ask = commands.add_parser("search", help="tester une question")
    ask.add_argument("question")
    ask.add_argument("--groups", nargs="+", default=[PUBLIC_GROUP])
    ask.add_argument("--limit", type=int, default=7)
    args = parser.parse_args()
    index = CorpusIndex(url=qdrant_url())
    try:
        if args.command == "sync":
            def progress(source_id, done, total):
                print(f"\r{source_id:28} {done}/{total}", end="", flush=True)
            for source_id, result in index.sync(only=args.only, progress=progress).items():
                print(f"\r{source_id:28} {result['status']:11} texts={result['texts']} figures={result['figures']}")
        else:
            result = index.search(args.question, args.groups, limit=args.limit)
            for record in result["evidence"]:
                print(f"[{record['id']}] {record['title'][:40]} › {record['section'][:60]} (p. {record['page']})")
                print("    " + record["text"][:220].replace("\n", " "))
            for figure in result["images"]:
                print(f"[figure {figure['id']}] {figure['text'][:80]}")
    finally:
        index.db.close()


if __name__ == "__main__":
    main()
