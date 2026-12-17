"""Modèles déterministes et comptes de test partagés par les suites."""
import tempfile
import unittest
from pathlib import Path

import numpy as np

from cybersecassist.agent.graph import build_graph
from cybersecassist.agent.schemas import Plan, Verdict
from cybersecassist.security.accounts import login_user, set_account
from cybersecassist.services.maintenance import store as service

APP_FILE = "../src/cybersecassist/web/app.py"


class FixtureEncoder:
    def encode(self, inputs, **kwargs):
        return np.array([[1., 0.] for item in inputs])

    def predict(self, pairs):
        return [float("AL-01" in passage) for question, passage in pairs]


class FixtureModels:
    text = visual = visual_text = reranker = FixtureEncoder()

    def plan(self, question):
        return Plan(reads=["get_equipment_history"], want_ticket=True)

    def answer(self, state):
        return {"status": "answered", "answer": "AL-01 correspond à un chemin FC dégradé.",
                "citations": ["table"], "uncertainties": []}

    def verify(self, state):
        return Verdict(supported=True, supporting_citations=["table"], reason="La ligne AL-01 soutient la réponse.")


def fixture_graph(model, tool):
    def search(question, attempt):
        return {"pages": [{"page": 5}], "images": [], "evidence": [
            {"id": "table", "document": "SAN-MAN-001", "page": 5, "text": "AL-01 : chemin FC dégradé"}]}
    return build_graph(search, model, tool)


class AnalystCase(unittest.TestCase):
    """Base temporaire avec un compte analyst du groupe de service."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = self.root / "maintenance.sqlite"
        set_account(self.db, "analyst", "mot-de-test-fictif", "analyst", "san")
        self.session = login_user(self.db, "analyst", "mot-de-test-fictif")
        self.draft = {"equipment_id": service.EQUIPMENT, "title": "AL-01", "description": "Chemin FC dégradé"}
