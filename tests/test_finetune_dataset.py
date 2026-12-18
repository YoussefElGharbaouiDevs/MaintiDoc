import json
import os
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from cybersecassist.finetune import dataset as ds

ATTACK = ds.ATTACK
LONG = " Adversaries use this to gain access and defenders should monitor and block it carefully." * 5


def attack(identifier, name, parent=None, tactics=("Initial Access",), kind="technique"):
    return {"id": f"{ATTACK}/{identifier}-{kind}-0", "source_id": ATTACK, "type": kind, "title": "MITRE ATT&CK",
            "section": f"{identifier} {name}", "text": f"{identifier} {name}.{LONG}", "attack_id": identifier,
            "parent_id": parent, "tactics": list(tactics), "page": None, "groups": ["all"]}


def pdf(source_id, number, section, text=None, kind="texte"):
    return {"id": f"{source_id}/p{number:03d}-t{number:04d}", "source_id": source_id, "type": kind,
            "title": f"Guide {source_id}", "section": section, "text": text or f"{section} procedure.{LONG}",
            "page": number, "groups": ["all"]}


def corpus():
    chunks = [attack("T1566", "Phishing"),
              attack("T1566.001", "Phishing: Spearphishing Attachment", "T1566"),
              attack("T1566.002", "Phishing: Spearphishing Link", "T1566"),
              attack("T1566.003", "Phishing: Spearphishing via Service", "T1566"),
              attack("T1190", "Exploit Public-Facing Application")]
    chunks += [attack(f"T1{n:03d}", f"Technique {n}", tactics=("Execution",)) for n in range(200, 230)]
    phases = ["Detection", "Containment", "Eradication", "Recovery", "Post-Incident", "Preparation",
              "Coordination", "Reporting", "Analysis", "Lessons", "Exercises", "Training"]
    chunks += [pdf("cisa-ir-vr-playbooks", n, f"{phase} › Step {n}") for n, phase in enumerate(phases * 3, 1)]
    chunks += [pdf("cisa-ir-vr-playbooks", 90, "Acknowledgements"),
               pdf("cisa-ir-vr-playbooks", 91, "Containment › Step 91", text="Too short."),
               {**pdf("cisa-ir-vr-playbooks", 92, "Containment"), "type": "image", "image": "x.png"}]
    return chunks


class FakeIndex:
    """Candidats : le positif est retrouvé sauf pour les questions contenant « introuvable »."""

    def __init__(self, chunks):
        self.chunks = chunks

    def candidates(self, question, groups, limit=30):
        if "introuvable" in question:
            return [c for c in self.chunks if c["type"] != "image"][:limit]
        wanted = question.split("::")[-1]
        ordered = sorted((c for c in self.chunks if c["type"] != "image"), key=lambda c: c["id"] != wanted)
        return ordered[:limit]


class FakeClient:
    def __init__(self):
        self.calls = []

    def show(self, model):
        return type("Shown", (), {"capabilities": ["completion", "thinking"]})()

    def chat(self, **kwargs):
        self.calls.append(kwargs)
        content = json.dumps({"english": "How do I handle this situation at work::", "french": "Que faire ici ?::"})
        return type("Reply", (), {"message": type("Message", (), {"content": content})()})()


class DatasetTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.ingested = self.root / "ingested"
        self.folder = self.root / "rr"
        self.chunks = corpus()
        by_source = defaultdict(list)
        for chunk in self.chunks:
            by_source[chunk["source_id"]].append(chunk)
        for source_id, rows in by_source.items():
            ds.write_jsonl(self.ingested / source_id / "chunks.jsonl", rows)
        self.passages = ds.select(self.ingested, self.folder)

    def test_selection_excludes_front_matter_and_keeps_families_in_one_split(self):
        ids = {p["id"] for p in self.passages}
        self.assertNotIn("cisa-ir-vr-playbooks/p090-t0090", ids)   # remerciements
        self.assertNotIn("cisa-ir-vr-playbooks/p091-t0091", ids)   # trop court
        self.assertFalse(any(p["type"] == "image" for p in self.passages))
        splits = defaultdict(set)
        for passage in self.passages:
            splits[passage["family"]].add(passage["split"])
        self.assertTrue(all(len(s) == 1 for s in splits.values()))
        self.assertEqual(len({p["split"] for p in self.passages if p["family"] == f"{ATTACK}/T1566"}), 1)
        self.assertEqual({p["split"] for p in self.passages}, {"train", "validation", "test"})

    def test_filters_reject_identifiers_copies_and_empty_questions(self):
        passage = {"text": "Isolate infected hosts at the switch level and preserve volatile memory before reimaging."}
        self.assertEqual(ds.rejection("", passage), "empty")
        self.assertEqual(ds.rejection("How do I stop T1566.001?", passage), "identifier")
        self.assertEqual(ds.rejection("What does GV.SC-08 say?", passage), "identifier")
        self.assertEqual(ds.rejection("Should we isolate infected hosts at the switch level and preserve volatile memory?",
                                      passage), "copies passage")
        self.assertIsNone(ds.rejection("How can we stop malware spreading between office computers?", passage))

    def test_structural_negatives_are_siblings_or_another_phase(self):
        layout = json.loads((self.folder / "families.json").read_text(encoding="utf-8"))
        by_id = {c["id"]: c for c in self.chunks if c["type"] != "image"}
        chunk = by_id[f"{ATTACK}/T1566.001-technique-0"]
        attachment = {**chunk, "unit": ds.unit(chunk),
                      "split": layout["split_of"][ds.family(chunk, layout["depths"])]}
        negative = ds.structural_negative(attachment, by_id, layout["split_of"], layout["depths"])
        self.assertIn(negative["attack_id"], {"T1566.002", "T1566.003"})  # sœur, jamais le parent T1566
        step = next(p for p in self.passages if p["source_id"] == "cisa-ir-vr-playbooks")
        negative = ds.structural_negative(step, by_id, layout["split_of"], layout["depths"])
        self.assertNotEqual(negative["section"].split(" › ")[0], step["section"].split(" › ")[0])
        self.assertEqual(layout["split_of"][ds.family(negative, layout["depths"])], step["split"])

    def test_generate_is_resumable_and_build_exports_portable_triplets(self):
        client = FakeClient()
        ds.generate(self.folder, model="qwen3.5:4b", limit=6, client=client, progress=lambda m: None)
        self.assertIs(client.calls[0]["think"], False)
        ds.generate(self.folder, model="qwen3.5:4b", limit=6, client=client, progress=lambda m: None)
        self.assertEqual(len(ds.read_jsonl(self.folder / "questions.jsonl")), 12)
        rows = ds.read_jsonl(self.folder / "questions.jsonl")
        for row in rows:  # La question désigne son passage pour l’index factice.
            row["english"] += row["passage_id"]
            row["french"] = "introuvable" if row is rows[0] else row["french"] + row["passage_id"]
        ds.write_jsonl(self.folder / "questions.jsonl", rows)
        manifest = ds.build(self.folder, self.ingested, FakeIndex(self.chunks), progress=lambda m: None)
        self.assertEqual(manifest["rejected"], {"positive not retrieved": 1})
        triplets = ds.read_jsonl(self.folder / "triplets.jsonl")
        layout = json.loads((self.folder / "families.json").read_text(encoding="utf-8"))
        for triplet in triplets:
            self.assertEqual(len(triplet["negatives"]), ds.NEGATIVES)
            self.assertEqual(triplet["negatives"][0]["kind"], "structural")
            for negative in triplet["negatives"]:
                self.assertNotEqual(negative["unit"], triplet["positive"]["unit"])
                chunk = next(c for c in self.chunks if c["id"] == negative["id"])
                self.assertEqual(layout["split_of"][ds.family(chunk, layout["depths"])], triplet["split"])
            self.assertEqual("candidates" in triplet, triplet["split"] != "train")

    def test_review_decisions_shape_the_final_dataset(self):
        base = {"family": "f", "source_id": "s", "language": "en", "query": "q?",
                "positive": {"id": "p", "unit": "u", "text": "P"}}
        negatives = [{"id": n, "unit": f"u{n}", "text": n, "kind": "mined"} for n in ("a", "b", "c")]
        candidates = [{"id": "p", "unit": "u"}, {"id": "p2", "unit": "u"}, {"id": "a", "unit": "ua"}]
        train_id = next(f"t{n}" for n in range(100) if not ds.needs_review({"id": f"t{n}", "split": "train"}))
        ds.write_jsonl(self.folder / "triplets.jsonl", [
            {**base, "id": "v1", "split": "validation", "negatives": negatives, "candidates": candidates},
            {**base, "id": "v2", "split": "validation", "negatives": negatives, "candidates": candidates},
            {**base, "id": "v3", "split": "test", "negatives": negatives, "candidates": candidates},
            {**base, "id": train_id, "split": "train", "negatives": negatives}])
        ds.record_review(self.folder, "v1", "fix", "Relecteur", "Question corrigée ?", {"a"})
        ds.record_review(self.folder, "v2", "reject", "Relecteur", reason="question peu claire")
        with self.assertRaises(ValueError):
            ds.record_review(self.folder, "v3", "accept", " ")
        kept, report = ds.final_triplets(self.folder)
        by_id = {t["id"]: t for t in kept}
        self.assertEqual(set(by_id), {"v1", train_id})
        self.assertEqual(by_id["v1"]["query"], "Question corrigée ?")
        self.assertEqual([n["id"] for n in by_id["v1"]["negatives"]], ["b", "c"])
        self.assertEqual(by_id["v1"]["relevant"], ["a", "p", "p2"])
        self.assertEqual(report["validation/test not reviewed"], 1)
        sample = [ds.needs_review({"id": f"x{n}", "split": "train"}) for n in range(2000)]
        self.assertAlmostEqual(sum(sample) / len(sample), 0.2, delta=0.03)

    def test_review_page_records_a_decision(self):
        ds.write_jsonl(self.folder / "triplets.jsonl", [{
            "id": "v1", "split": "validation", "language": "fr", "source_id": "s", "family": "f", "query": "Que faire ?",
            "positive": {"id": "p", "unit": "u", "text": "Isoler le poste."},
            "negatives": [{"id": "a", "unit": "ua", "text": "Sauvegarder.", "kind": "mined"}], "candidates": []}])
        with patch.dict(os.environ, {"CYBERSEC_REVIEW_DIR": str(self.folder)}):
            app = AppTest.from_file("../src/cybersecassist/finetune/review.py", default_timeout=60).run()
            app.sidebar.text_input(key="reviewer").set_value("Relecteur").run()
            next(b for b in app.button if b.label == "Accepter").click().run()
        reviews = ds.latest_reviews(self.folder)
        self.assertEqual((reviews["v1"]["decision"], reviews["v1"]["reviewer"]), ("accept", "Relecteur"))


if __name__ == "__main__":
    unittest.main()
