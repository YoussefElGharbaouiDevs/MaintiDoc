import json
import math
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cybersecassist.finetune import evaluate as ev
from cybersecassist.settings import PROJECT_ROOT

BASE_CACHE = PROJECT_ROOT / "data" / "huggingface" / "hub" / "models--cross-encoder--mmarco-mMiniLMv2-L12-H384-v1"


class KeywordReranker:
    """Score 1 si le passage contient le mot-clé de la question (avant « ? »)."""

    def predict(self, pairs, batch_size=64, show_progress_bar=False):
        return [1.0 if query.split()[-1].strip("?") in text else 0.0 for query, text in pairs]


def question(identifier, keyword, order, relevant, split="test", language="en"):
    return {"id": identifier, "split": split, "language": language, "source_id": "s", "query": f"about {keyword}?",
            "relevant": relevant, "positive": {"id": relevant[0], "text": f"{keyword} answer"},
            "negatives": [{"id": "n", "text": "other", "kind": "mined"}],
            "candidates": [{"id": c, "unit": c, "text": f"{keyword} answer" if c in relevant else "other"} for c in order]}


class MetricTests(unittest.TestCase):
    def test_metric_values(self):
        self.assertEqual(ev.ndcg(["a", "b"], {"a"}), 1.0)
        self.assertAlmostEqual(ev.ndcg(["x", "a"], {"a"}), 1 / math.log2(3))
        self.assertAlmostEqual(ev.ndcg(["a", "x", "b"], {"a", "b"}), (1 + 0.5) / (1 + 1 / math.log2(3)))
        self.assertEqual(ev.mrr(["x", "y", "a"], {"a"}), 1 / 3)
        self.assertEqual(ev.mrr(["x"] * 10 + ["a"], {"a"}), 0.0)
        self.assertEqual(ev.recall(["a", "x", "x", "x", "x", "b"], {"a", "b"}), 0.5)

    def test_compare_measures_hybrid_rerank_fusion_and_gap(self):
        triplets = [question("q1", "alpha", ["x", "y", "z", "w", "v", "p"], ["p"]),
                    question("q2", "beta", ["p", "x"], ["p"], language="fr")]
        results = ev.compare(triplets, {"original": KeywordReranker(), "finetuned": KeywordReranker()})
        configs = results["configurations"]
        self.assertEqual(configs["hybrid"]["all"]["mrr@10"], round((1 / 6 + 1) / 2, 4))
        self.assertEqual(configs["original/rerank"]["all"]["mrr@10"], 1.0)
        self.assertEqual(configs["original/rerank"]["language"]["fr"]["n"], 1)
        # Fusion : rang hybride 5 et rang reranker 0 ; le candidat de tête hybride reste devant.
        self.assertLess(configs["original/fusion"]["all"]["mrr@10"], 1.0)
        self.assertEqual(results["finetuned_vs_original"]["rerank"]["ndcg@5"]["difference"], 0.0)
        gain = results["finetuned_vs_hybrid"]["rerank"]
        self.assertGreater(gain["difference"], 0)
        self.assertLessEqual(gain["low"], gain["difference"])
        self.assertLessEqual(gain["difference"], gain["high"])

    def test_rank_fusion_keeps_a_strong_retrieval_candidate(self):
        records = [{"id": n} for n in "abcdefghij"]
        # « a », premier en recherche mais dernier pour le reranker, reste dans la première moitié (5e sur 10).
        scores = [1, 10, 9, 8, 7, 6, 5, 4, 3, 2]
        self.assertEqual([r["id"] for r in ev.fuse_rankings(records, scores)].index("a"), 4)
        self.assertEqual(ev.fuse_rankings(records, list(range(10, 0, -1)))[0]["id"], "a")

    def test_relevant_outside_candidates_is_ignored(self):
        triplet = question("q", "alpha", ["p", "x"], ["p", "missing"])
        self.assertEqual(ev.per_question([triplet])[0]["ndcg@5"], 1.0)


class PrecisionTests(unittest.TestCase):
    def test_bf16_is_off_when_the_gpu_only_emulates_it(self):
        import torch
        from cybersecassist.finetune.train import native_bf16
        with patch("torch.cuda.is_bf16_supported", side_effect=lambda including_emulation=True: including_emulation):
            self.assertFalse(native_bf16(torch.device("cuda")))
        with patch("torch.cuda.is_bf16_supported", return_value=True):
            self.assertTrue(native_bf16(torch.device("cuda")))
            self.assertFalse(native_bf16(torch.device("cpu")))


@unittest.skipUnless(BASE_CACHE.exists(), "reranker d’origine absent du cache local")
class TrainingTests(unittest.TestCase):
    def test_tiny_training_run_keeps_best_state_and_saves_model(self):
        from cybersecassist.finetune import train as tr
        os.environ.setdefault("HF_HOME", str(PROJECT_ROOT / "data" / "huggingface"))
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        triplets = [question(f"t{n}", word, ["p", "x"], ["p"], split="train")
                    for n, word in enumerate(["phishing", "ransomware", "sauvegarde", "injection"])]
        validation = [question("v1", "phishing", ["x", "p"], ["p"], split="validation")]
        self.assertEqual(len(tr.training_pairs(triplets)), 8)
        with tempfile.TemporaryDirectory() as folder:
            result = tr.train(triplets, validation, Path(folder) / "model", epochs=1, batch_size=4,
                              max_length=64, device="cpu", progress=lambda m: None)
            self.assertEqual([h["epoch"] for h in result["history"]], [0, 1])
            self.assertIn(result["best_epoch"], (0, 1))
            self.assertTrue((Path(folder) / "model" / "config.json").exists())
            reloaded = ev.load_reranker(Path(folder) / "model", "cpu")
            self.assertEqual(len(ev.score(reloaded, validation)[0]), 2)
            json.dumps(result)  # La fiche du modèle doit rester sérialisable.


if __name__ == "__main__":
    unittest.main()
