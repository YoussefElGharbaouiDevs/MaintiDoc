import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
from cryptography.fernet import Fernet
from PIL import Image

from cybersecassist.knowledge.hybrid import CORPUS_COLLECTION, FIGURE_COLLECTION, CorpusIndex, embed_text, main
from cybersecassist.security.vault import WrongKeyError, cipher

VOCABULARY = ["ransomware", "phishing", "backup", "isolate", "report", "attachment", "logs", "contain"]


def words(text):
    return re.findall(r"[a-z0-9.]+", text.lower())


class FakeEncoders:
    """Encodeurs déterministes : un mot du vocabulaire = une dimension ; sparse = mots hachés."""

    class Clip:
        def encode(self, inputs, **kwargs):
            return np.array([[1.0, 0.0] for _ in inputs])

    class Rerank:
        def predict(self, pairs):
            return [len(set(words(q)) & set(words(p))) for q, p in pairs]

    visual = visual_text = Clip()
    reranker = Rerank()

    def hybrid(self, texts):
        results = []
        for text in texts:
            tokens = words(text)
            dense = np.array([float(w in tokens) for w in VOCABULARY] + [0.01])
            sparse = {int(hashlib.md5(w.encode()).hexdigest()[:6], 16): 1.0 for w in set(tokens)}
            results.append((dense / np.linalg.norm(dense), sparse))
        return results


def chunk(source_id, identifier, text, section="Response", groups=("all",), kind="texte", **extra):
    return {"id": f"{source_id}/{identifier}", "source_id": source_id, "title": f"Guide {source_id}",
            "section": section, "text": text, "type": kind, "page": 1, "groups": list(groups), **extra}


class HybridIndexTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.ingested = self.root / "ingested"
        self.index = CorpusIndex(self.root / "qdrant", FakeEncoders(), ingested=self.ingested)
        self.addCleanup(self.index.db.close)

    def write_source(self, source_id, chunks, figure=None):
        folder = self.ingested / source_id
        (folder / "images").mkdir(parents=True, exist_ok=True)
        if figure:
            buffer = io.BytesIO()
            Image.new("RGB", (150, 100), "red").save(buffer, "PNG")
            (folder / "images" / figure["image"]).write_bytes(buffer.getvalue())
            chunks = chunks + [figure]
        content = "".join(json.dumps(c) + "\n" for c in chunks)
        (folder / "chunks.jsonl").write_text(content, encoding="utf-8")
        (folder / "state.json").write_text(json.dumps(
            {"chunks_sha256": hashlib.sha256(content.encode()).hexdigest()}), encoding="utf-8")

    def count(self, collection, source_id=None):
        from qdrant_client import models
        where = None if source_id is None else models.Filter(must=[models.FieldCondition(
            key="source_id", match=models.MatchValue(value=source_id))])
        return self.index.db.count(collection, count_filter=where).count

    def test_sync_is_incremental_and_replaces_old_revisions(self):
        self.write_source("cisa", [chunk("cisa", "a", "Isolate infected hosts to contain ransomware.")])
        self.write_source("nist", [chunk("nist", "a", "Keep offline backup copies.")])
        self.assertEqual({r["status"] for r in self.index.sync().values()}, {"indexed"})
        self.assertEqual({r["status"] for r in self.index.sync().values()}, {"up to date"})
        self.write_source("cisa", [chunk("cisa", "b", "Report phishing to the SOC."),
                                   chunk("cisa", "c", "Collect logs.")])
        self.assertEqual(self.index.sync()["cisa"]["status"], "indexed")
        self.assertEqual(self.count(CORPUS_COLLECTION, "cisa"), 2)
        shutil.rmtree(self.ingested / "nist")
        self.index.sync()
        self.assertEqual(self.count(CORPUS_COLLECTION, "nist"), 0)

    def test_groups_filter_private_chunks(self):
        self.write_source("mixed", [chunk("mixed", "public", "Report phishing attachment."),
                                    chunk("mixed", "soc", "Phishing attachment runbook.", section="SOC", groups=["soc"])])
        self.index.sync()
        visible = {r["id"] for r in self.index.search("phishing attachment", ["san"])["evidence"]}
        self.assertEqual(visible, {"mixed/public"})
        visible = {r["id"] for r in self.index.search("phishing attachment", ["soc"])["evidence"]}
        self.assertEqual(visible, {"mixed/public", "mixed/soc"})

    def test_attack_identifier_is_found_exactly(self):
        chunks = [chunk("attack", f"T15{n:02d}", f"Unrelated technique number {n}.", section=f"T15{n:02d}",
                        kind="technique", attack_id=f"T15{n:02d}") for n in range(40)]
        chunks.append(chunk("attack", "T1566.001", "Spearphishing Attachment.", section="T1566.001",
                            kind="technique", attack_id="T1566.001"))
        self.write_source("attack", chunks)
        self.index.sync()
        records = self.index.candidates("What is t1566.001?", ["all"], limit=3)
        self.assertEqual(records[0]["id"], "attack/T1566.001")

    def test_reranking_section_diversity_and_figures(self):
        figure = chunk("cisa", "fig", "Figure 1: Ransomware response", section="Ransomware", kind="image",
                       image="p001-img01.png")
        unrelated = chunk("cisa", "other-fig", "Org chart", section="Governance", kind="image", image="p002-img01.png")
        chunks = [chunk("cisa", f"r{n}", f"Contain ransomware step {n}: isolate hosts.", section="Ransomware")
                  for n in range(4)]
        chunks.append(chunk("cisa", "backup", "Ransomware recovery from backup.", section="Recovery"))
        self.write_source("cisa", chunks, figure)
        (self.ingested / "cisa" / "images" / "p002-img01.png").write_bytes(
            (self.ingested / "cisa" / "images" / "p001-img01.png").read_bytes())
        lines = (self.ingested / "cisa" / "chunks.jsonl").read_text(encoding="utf-8") + json.dumps(unrelated) + "\n"
        (self.ingested / "cisa" / "chunks.jsonl").write_text(lines, encoding="utf-8")
        (self.ingested / "cisa" / "state.json").write_text(json.dumps({"chunks_sha256": "changed"}), encoding="utf-8")
        self.index.sync()
        self.assertEqual(self.count(FIGURE_COLLECTION), 2)
        result = self.index.search("contain ransomware isolate hosts", ["all"], limit=5)
        sections = [r["section"] for r in result["evidence"]]
        self.assertEqual(sections.count("Ransomware"), 2)
        self.assertIn("Recovery", sections)
        self.assertEqual(result["evidence"][0]["document"], "Guide cisa")
        self.assertEqual([f["id"] for f in result["images"]], ["cisa/fig"])
        self.assertTrue(result["images"][0]["bytes"].startswith(b"\x89PNG"))

    def test_incident_search_keeps_to_procedures_and_cited_techniques(self):
        self.write_source("cisa", [chunk("cisa", "steps", "Isolate the workstation and report phishing.")])
        self.write_source("attack", [chunk("attack", name, "Phishing attachment sent by mail.", section=name,
                                           kind="technique", attack_id=name) for name in ("T1566", "T1598")])
        self.index.sync()
        found = lambda question, **options: [r["id"] for r in self.index.search(question, ["all"], **options)["evidence"]]
        self.assertEqual(found("phishing attachment mail")[0].split("/")[0], "attack")
        self.assertEqual(found("phishing attachment mail", incident=True), ["cisa/steps"])
        self.assertEqual(found("phishing T1566", incident=True), ["attack/T1566", "cisa/steps"])

    def test_a_message_only_received_is_searched_as_a_report(self):
        self.write_source("cisa", [chunk("cisa", "steps", "Isolate the workstation.")])
        self.index.sync()
        with patch.object(self.index, "candidates", return_value=[]) as candidates:
            self.index.search("Est-ce normal ?", ["all"], incident=True, focus="received")
            self.index.search("Est-ce normal ?", ["all"], focus="received")
            self.index.search("Mot de passe volé", ["all"], incident=True)
        self.assertTrue(candidates.call_args_list[0].args[0].startswith("Report a suspicious message"))
        self.assertEqual(candidates.call_args_list[1].args[0], "Est-ce normal ?")
        self.assertEqual(candidates.call_args_list[2].args[0], "Mot de passe volé")  # Question de la personne : telle quelle.

    def test_reranker_can_put_attack_before_the_guides(self):
        guides = [chunk(f"g{n}", "c", "Report phishing.", section="Report") for n in range(8)]
        for guide in guides:
            self.write_source(guide["source_id"], [guide])
        self.write_source("attack", [chunk("attack", "T1566", "Phishing attachment sent by mail.", section="T1566",
                                           kind="technique", attack_id="T1566")])
        self.index.sync()
        records = self.index.candidates("phishing attachment mail", ["all"])
        self.assertEqual(records[-1]["id"], "attack/T1566")  # Les guides forment la première réserve.
        evidence = self.index.search("phishing attachment mail", ["all"])["evidence"]
        self.assertEqual(evidence[0]["id"], "attack/T1566")

    def test_cited_technique_chunks_lead_and_guides_are_not_crowded_out(self):
        chunks = [chunk("attack", f"T1566.001-{kind}-{n}", f"Spearphishing {kind} {n}.", section="T1566.001",
                        kind=kind, attack_id="T1566.001") for kind in ("detection", "mitigation", "technique") for n in (1, 0)]
        chunks += [chunk("attack", f"T{n}", f"Phishing mitigate technique {n}.", section=f"T{n}", kind="technique",
                         attack_id=f"T{n}") for n in range(1000, 1060)]
        self.write_source("attack", chunks)
        self.write_source("guide", [chunk("guide", "g", "Report phishing and mitigate quickly.", section="Phishing")])
        self.index.sync()
        evidence = self.index.search("How do we mitigate T1566.001 phishing?", ["all"])["evidence"]
        self.assertEqual([r["id"] for r in evidence[:4]], ["attack/T1566.001-technique-0", "attack/T1566.001-technique-1",
                                                           "attack/T1566.001-mitigation-0", "attack/T1566.001-mitigation-1"])
        self.assertIn("guide/g", [r["id"] for r in evidence])
        self.assertLessEqual(sum(r["source_id"] == "attack" for r in evidence), 4)

    def test_comparing_techniques_returns_each_of_them(self):
        names = ("T1059", "T1078", "T1190", "T1486", "T1566")
        self.write_source("attack", [chunk("attack", f"{name}-{kind}-{n}", f"{name} {kind} {n}.", section=name, kind=kind,
                                           attack_id=name) for name in names for kind in ("technique", "mitigation") for n in (0, 1)])
        self.index.sync()
        found = lambda question, limit: [r["attack_id"] for r in self.index.search(question, ["all"], limit=limit)["evidence"]]
        self.assertEqual(found("Difference between T1566 and T1059?", 5), ["T1059", "T1566", "T1059", "T1566"])
        self.assertEqual(set(found("Compare T1059 T1078 T1190 T1486 T1566", 5)), set(names))

    def test_a_photo_does_not_bring_unrelated_figures_and_exclusions_apply(self):
        self.write_source("cisa", [chunk("cisa", "a", "Report phishing.", section="Phishing"),
                                   chunk("cisa", "b", "Phishing: report it to the SOC.", section="Phishing 2")],
                          chunk("cisa", "logo", "Logo", section="Cover", kind="image", image="logo.png"))
        self.index.sync()
        picture = io.BytesIO()
        Image.new("RGB", (150, 100), "white").save(picture, "PNG")
        result = self.index.search("Is this phishing?", ["all"], photo=picture.getvalue())
        self.assertEqual(result["images"], [])
        result = self.index.search("Is this phishing?", ["all"], exclude=["cisa/a"])
        self.assertEqual([r["id"] for r in result["evidence"]], ["cisa/b"])

    def test_interrupted_indexing_resumes(self):
        self.write_source("cisa", [chunk("cisa", f"c{n}", f"Report phishing {n}.") for n in range(40)])
        encoded, stopped = [], []
        original = FakeEncoders.hybrid

        def counting(encoders, texts):
            if encoded and not stopped:
                stopped.append(True)
                raise RuntimeError("arrêt")
            encoded.extend(texts)
            return original(encoders, texts)
        with patch.object(FakeEncoders, "hybrid", counting):
            with self.assertRaises(RuntimeError):
                self.index.sync()
            encoded.clear()
            self.assertEqual(self.index.sync()["cisa"]["status"], "indexed")
        self.assertEqual(len(encoded), 24)
        self.assertEqual(self.count(CORPUS_COLLECTION), 40)

    def test_index_from_another_machine_is_reported_then_rebuilt(self):
        self.write_source("cisa", [chunk("cisa", "a", "Report phishing.")])
        self.index.sync()
        self.addCleanup(cipher.cache_clear)
        with patch.dict(os.environ, {"CYBERSEC_DATA_KEY": Fernet.generate_key().decode()}):
            cipher.cache_clear()
            with self.assertRaisesRegex(WrongKeyError, "autre clé"):
                self.index.search("phishing", ["all"])
            self.assertEqual(self.index.sync()["cisa"]["status"], "indexed")
            self.assertEqual(len(self.index.search("phishing", ["all"])["evidence"]), 1)
            self.assertEqual(self.index.sync()["cisa"]["status"], "up to date")

    def test_command_line_refuses_plain_http_to_a_remote_server(self):
        with patch.dict(os.environ, {"QDRANT_URL": "http://qdrant.example.com:6333"}), \
                patch("sys.argv", ["hybrid", "search", "x"]), self.assertRaisesRegex(ValueError, "HTTPS"):
            main()

    def test_embedded_text_carries_title_and_section_once(self):
        self.assertEqual(embed_text(chunk("x", "a", "Body.", section="2. Respond")), "Guide x › 2. Respond\n\nBody.")
        self.assertEqual(embed_text(chunk("x", "b", "T1566 Phishing. Tactics", section="T1566 Phishing")),
                         "Guide x\n\nT1566 Phishing. Tactics")


if __name__ == "__main__":
    unittest.main()
