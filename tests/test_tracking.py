"""Suivi MLflow, avec un faux serveur : le paquet mlflow n’est pas nécessaire."""
import json
import os
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

from cybersecassist.evaluation import tracking
from cybersecassist.evaluation.run import merged, regrade
from cybersecassist.evaluation.scenarios import build

REPORT = {"kind": "scenario-evaluation", "created": "20261225T165725Z", "code": "abc1234", "with_model": True, "text_only": False, "scenarios": 4,
          "metrics": {"passed": 0.75, "by_category": {"email": {"passed": 3, "n": 4}}, "by_check": {"cited": {"passed": 4, "n": 4}},
                      "by_model": {"gemini": 3, "qwen": 1}, "seconds_median": 30.0, "seconds_p95": None},
          "details": [{"versions": {"model": "qwen", "answer": "v5"}}] + [{"versions": {"model": "gemini", "answer": "v5"}}] * 3}
TRAINING = {"kind": "reranker-training", "created": "20261219T165929Z", "dataset": {"sha256": "5d", "report": {"kept (train)": 714}}, "params": {"epochs": 2},
            "history": [{"epoch": 0, "validation": {"rerank": {"ndcg@5": 0.65}}}, {"epoch": 1, "train_loss": 0.49, "validation": {"rerank": {"ndcg@5": 0.72}}}]}


class FakeClient:
    def __init__(self, fail=False):
        self.runs, self.fail = {}, fail

    def get_experiment_by_name(self, name):
        return SimpleNamespace(experiment_id=name)

    def search_runs(self, experiments, query, max_results):
        digest = query.split("'")[1]
        return [r for r in self.runs.values() if r["tags"].get("report_sha256") == digest and r["status"] == "FINISHED"]

    def create_run(self, experiment, start_time, run_name):
        self.runs[run_name] = {"experiment": experiment, "start": start_time, "tags": {}, "params": {}, "metrics": [], "files": [], "status": "RUNNING"}
        return SimpleNamespace(info=SimpleNamespace(run_id=run_name))

    def log_batch(self, run_id, metrics=(), params=(), tags=()):
        run = self.runs[run_id]
        run["metrics"] += metrics
        run["params"] |= {p.key: p.value for p in params}
        run["tags"] |= {t.key: t.value for t in tags}

    def log_artifact(self, run_id, path):
        if self.fail:
            raise ConnectionError("serveur arrêté")
        self.runs[run_id]["files"].append(Path(path).name)

    def set_tag(self, run_id, key, value):
        self.runs[run_id]["tags"][key] = value

    def set_terminated(self, run_id, status, end_time=None):
        self.runs[run_id]["status"] = status


class TrackingTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "20261225T165725Z.json"
        self.path.write_text(json.dumps(REPORT), encoding="utf-8")
        entities = ModuleType("mlflow.entities")
        entities.Metric = namedtuple("Metric", "key value timestamp step")
        entities.Param, entities.RunTag = namedtuple("Param", "key value"), namedtuple("RunTag", "key value")
        modules = patch.dict(sys.modules, {"mlflow": ModuleType("mlflow"), "mlflow.entities": entities})
        modules.start()
        self.addCleanup(modules.stop)

    def test_scenario_report(self):
        params, metrics = tracking.summarize(REPORT)
        values = {name: value for name, value, _ in metrics}
        self.assertEqual((params["version.model"], params["version.answer"]), ("gemini, qwen", "v5"))
        self.assertEqual((values["passed_rate"], values["passed_count"], values["category/email"], values["answers/gemini"]), (0.75, 3, 0.75, 3))
        self.assertNotIn("seconds_p95", values)

    def test_training_keeps_one_point_per_epoch(self):
        params, metrics = tracking.summarize(TRAINING)
        self.assertEqual([(value, step) for name, value, step in metrics if name == "validation/rerank/ndcg_at_5"], [(0.65, 0), (0.72, 1)])
        self.assertEqual((params["dataset.report.kept train"], params["params.epochs"]), ("714", "2"))

    def test_same_file_is_imported_once_with_its_own_date(self):
        client = FakeClient()
        self.assertEqual(tracking.record_run(client, REPORT, "essai", self.path), "essai")
        self.assertIsNone(tracking.record_run(client, REPORT, "essai-bis", self.path))
        run = client.runs["essai"]
        self.assertEqual((run["start"], run["tags"]["human_review"], run["files"]), (1798217845000, "non", [self.path.name]))

    def test_interrupted_import_can_be_retried(self):
        client = FakeClient(fail=True)
        with self.assertRaises(ConnectionError):
            tracking.record_run(client, REPORT, "coupé", self.path)
        self.assertEqual(client.runs["coupé"]["status"], "FAILED")
        client.fail = False
        self.assertEqual(tracking.record_run(client, REPORT, "repris", self.path), "repris")

    def test_a_stopped_server_never_loses_the_evaluation(self):
        with patch.dict(os.environ, {"MLFLOW_TRACKING_URI": "http://127.0.0.1:1"}), patch.object(tracking, "_client", return_value=FakeClient(fail=True)):
            with self.assertLogs("cybersecassist", "WARNING"):
                self.assertFalse(tracking.log_run(REPORT, "essai", self.path))
        with patch.dict(os.environ, {"MLFLOW_TRACKING_URI": ""}), patch.object(tracking, "_client", side_effect=AssertionError):
            self.assertFalse(tracking.log_run(REPORT, "essai", self.path))


class MergeTests(unittest.TestCase):
    def test_current_rules_apply_and_the_last_file_wins(self):
        row = next(r for r in build() if r["category"] == "email" and r["language"] == "en")
        detail = {"id": row["id"], "category": "email", "language": "en", "question": row["question"], "status": "answered", "found_category": "phishing",
                  "sources": ["SOUMISSION"], "checks": {"cited": True, "model_check": True, "verdict": True}, "passed": True, "seconds": 1,
                  "answer": "Ce message présente des indices suspects, contactez votre équipe informatique et ne cliquez pas sur le lien."}
        self.assertFalse(regrade(detail, row)["passed"])
        self.assertTrue(regrade(detail, row)["checks"]["verdict"])
        cut = {"id": row["id"], "checks": {"completed": False}, "passed": False, "answer": ""}
        self.assertEqual(regrade(cut, row), cut)
        with tempfile.TemporaryDirectory() as folder:
            first, second = Path(folder) / "a.jsonl", Path(folder) / "b.jsonl"
            first.write_text(json.dumps(cut) + "\n", encoding="utf-8")
            good = {**detail, "answer": "This message shows suspicious signs. Contact your IT team and do not click the link."}
            second.write_text(json.dumps(good) + "\n", encoding="utf-8")
            self.assertEqual([d["passed"] for d in merged([first, second])], [True])
