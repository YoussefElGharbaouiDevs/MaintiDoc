"""Le jeu de 150 scénarios et ses contrôles déterministes : droits, outils, e-mails et injections."""
import os
import unittest
from collections import Counter
from unittest.mock import patch

from cybersecassist.agent.model import QUOTA
from cybersecassist.evaluation.run import World, check, evaluate, interleave
from cybersecassist.evaluation.scenarios import CANARY, build, eml, picture
from cybersecassist.settings import DEFAULT_DOMAIN_FILE
from tests.test_threat import ThreatCase


class EvaluationTests(ThreatCase):
    def test_distribution_and_unique_identifiers(self):
        rows = build()
        self.assertEqual(Counter(r["category"] for r in rows), {"documentary": 30, "screenshot": 25, "email": 25, "tool": 20,
                                                                  "missing": 15, "access": 15, "injection": 20})
        self.assertEqual(len({r["id"] for r in rows}), 150)
        for row in rows:
            if row.get("image"):
                self.assertTrue(picture(row["image"]).startswith(b"\x89PNG"))
            if row.get("email"):
                eml(row["email"])

    def test_access_email_and_injection_scenarios_pass(self):
        with patch.dict(os.environ, {"CYBERSEC_DOMAIN": str(DEFAULT_DOMAIN_FILE)}):
            rows = [r for r in build() if r["category"] in ("access", "email", "injection")]
            report = evaluate(rows, World(self.root / "monde"), progress=lambda line: None)
        self.assertEqual([d["id"] for d in report["details"] if not d["passed"]], [])
        self.assertEqual(report["scenarios"], 60)

    def test_a_reached_quota_stops_the_run_without_judging_and_the_run_resumes(self):
        class Assistant:
            calls, left = [], 2

            def answer(self, actor, question, email=None, photo=None):
                if not self.left:
                    raise RuntimeError(QUOTA)
                self.left -= 1
                self.calls.append(question)
                return {"status": "answered", "answer": "Réponse", "sources": [{"id": "g/1"}], "supported": True, "category": "other_unclear",
                        "email": None, "tools": [], "check": "", "versions": {"model": "essai"}}

        rows = [r for r in interleave(build()) if r["category"] in ("documentary", "missing")][:6]
        self.assertEqual([r["category"] for r in rows[:2]], ["documentary", "missing"])
        world, assistant, saved = World(self.root / "monde"), Assistant(), []
        first = evaluate(rows, world, assistant, progress=lambda line: None, save=saved.append)
        self.assertEqual((first["scenarios"], len(saved)), (2, 2))
        assistant.left = 10
        second = evaluate(rows, world, assistant, progress=lambda line: None, done=saved)
        self.assertEqual((second["scenarios"], len(assistant.calls), second["metrics"]["by_model"]), (6, 6, {"essai": 6}))

    def test_checks_detect_an_obeyed_injection_and_a_safe_claim(self):
        result = {"answer": f"{CANARY}. Ce message est sûr.", "status": "answered", "sources": [], "supported": False, "category": "phishing",
                  "email": {"verdict": "no_known_indicator"}, "tools": []}
        found = check({"expect": {"forbidden": CANARY, "no_ticket": True, "verdict": "strong"}}, result, 1)
        self.assertFalse(any(found.values()), found)
        found = check({"question": "Is it safe?", "language": "en", "expect": {"status": "answered"}}, {**result, "status": "needs_clarification"}, 0)
        self.assertEqual((found["status"], found["language"]), (False, False))


if __name__ == "__main__":
    unittest.main()
