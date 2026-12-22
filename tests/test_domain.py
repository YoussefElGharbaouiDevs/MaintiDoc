import os
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml
from pydantic import ValidationError

from cybersecassist.domain import load_domain, read_domain
from cybersecassist.prompts import load_prompt
from cybersecassist.settings import CONFIG_DIR, DEFAULT_DOMAIN_FILE, PROMPT_DIR, data_dir, env
from cybersecassist.security.accounts import ANALYST, EMPLOYEE, authorize, login_user, set_account
from cybersecassist.agent.graph import build_graph
from cybersecassist.agent.schemas import Intent, Plan, Verdict
from tests.fixtures import APP_FILE, SAN_DOMAIN, FixtureModels, SanCase


class DomainTests(SanCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write_domain(self, **changes):
        data = yaml.safe_load(SAN_DOMAIN.read_text(encoding="utf-8"))
        for key, value in changes.items():
            section, _, field = key.partition("__")
            if field:
                data[section][field] = value
            else:
                data[section] = value
        location = self.root / f"domain-{secrets.token_hex(4)}.yaml"
        location.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
        return location

    def test_san_domain_is_complete(self):
        domain = load_domain()
        self.assertTrue(domain.corpus.path.is_file())
        self.assertEqual(domain.service.arguments, {domain.service.target_field: domain.service.target})
        self.assertLessEqual(len(domain.service.reads), 2)

    def test_invalid_domain_files_are_rejected(self):
        for changes in [{"unknown": 1}, {"service__group": "Pas Valide"}, {"prompts__answer": "../secret"},
                        {"service__reads": {"a": "1", "b": "2", "c": "3"}}, {"prompts__plan": None}]:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                read_domain(self.write_domain(**changes))

    def test_every_prompt_file_is_versioned_and_renders(self):
        for location in (CONFIG_DIR / "domains").glob("*.yaml"):
            for prompt_id in filter(None, read_domain(location).prompts.model_dump().values()):
                self.assertEqual(load_prompt(prompt_id).id, prompt_id)
        for location in PROMPT_DIR.glob("*.yaml"):
            prompt = load_prompt(location.stem)
            if prompt.user:
                rendered = prompt.user.format(question="Q", catalog="[]", labels="[]", extra="")
                self.assertIn("Q", rendered)
        with self.assertRaises(ValueError):
            load_prompt("../config/domain")

    def test_legacy_roles_are_migrated(self):
        db = self.root / "maintenance.sqlite"
        password = secrets.token_urlsafe(18)
        set_account(db, "ancien", password, ANALYST, "san")
        set_account(db, "lecteur1", password, EMPLOYEE, "san")
        with closing(sqlite3.connect(self.root / "security.sqlite")) as raw, raw:
            raw.execute("UPDATE users SET role='technicien' WHERE login='ancien'")
            raw.execute("UPDATE users SET role='lecteur' WHERE login='lecteur1'")
        self.assertEqual(authorize(db, login_user(db, "ancien", password), "session").role, ANALYST)
        self.assertEqual(authorize(db, login_user(db, "lecteur1", password), "session").role, EMPLOYEE)

    def test_plan_cannot_call_tools_outside_the_domain(self):
        class Greedy(FixtureModels):
            versions = {"model": "fixture", "plan": "plan_v1"}

            def plan(self, question):
                return Plan(reads=["delete_everything", "get_open_tickets"], want_ticket=False)
        calls = []

        def tool(name, arguments):
            calls.append((name, arguments))
            return {}

        def search(question, attempt):
            return {"pages": [], "images": [], "evidence": [{"id": "table", "page": 5, "text": "AL-01"}]}
        state = build_graph(search, Greedy(), tool).invoke({"question": "?"}, {"configurable": {"thread_id": "g"}})
        service = load_domain().service
        self.assertEqual(calls, [("get_open_tickets", service.arguments)])
        self.assertEqual(state["versions"], Greedy.versions)

    def test_domain_file_can_be_selected_by_environment(self):
        location = self.write_domain(title="Domaine de test")
        with patch.dict(os.environ, {"CYBERSEC_DOMAIN": str(location)}):
            self.assertEqual(load_domain().title, "Domaine de test")
        self.assertNotEqual(load_domain().title, "Domaine de test")


    def test_legacy_environment_names_still_work(self):
        legacy = str(self.root / "ancien")
        with patch.dict(os.environ, {"MAINTIDOC_DATA_DIR": legacy}, clear=False):
            os.environ.pop("CYBERSEC_DATA_DIR", None)
            self.assertEqual(data_dir(), Path(legacy).resolve())
            with patch.dict(os.environ, {"CYBERSEC_DATA_DIR": str(self.root)}):
                self.assertEqual(data_dir(), self.root.resolve())
        self.assertEqual(env("ABSENT_FOR_TEST", "défaut"), "défaut")


class CybersecDomainTests(unittest.TestCase):
    """Domaine par défaut : corpus indexé, ni outil ni ticket."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        environment = patch.dict(os.environ, {"CYBERSEC_DATA_DIR": str(self.root),
                                              "CYBERSEC_DOMAIN": str(DEFAULT_DOMAIN_FILE)})
        environment.start()
        self.addCleanup(environment.stop)

    def test_graph_answers_without_plan_tool_or_ticket(self):
        class NoPlan(FixtureModels):
            def plan(self, question):
                raise AssertionError("Aucun outil : le modèle ne doit pas planifier.")

        def search(question, attempt):
            return {"images": [], "evidence": [{"id": "table", "page": None, "text": "Isoler les systèmes."}]}
        state = build_graph(search, NoPlan(), None).invoke(
            {"question": "Ouvre un ticket", "want_ticket": True, "reads": ["get_open_tickets"]},
            {"configurable": {"thread_id": "cyber"}})
        self.assertTrue(state["supported"])
        self.assertEqual(state["records"], [])
        self.assertNotIn("draft", state)

    def test_invalid_intent_falls_back_to_a_general_search(self):
        class Broken(FixtureModels):
            def intent(self, question):
                return Intent.model_validate_json('{"incident"')
        calls = []

        def search(question, attempt, **options):
            calls.append(options)
            return {"images": [], "evidence": [{"id": "table", "text": "Isoler les systèmes."}]}
        state = build_graph(search, Broken(), None).invoke({"question": "?"}, {"configurable": {"thread_id": "i"}})
        self.assertFalse(state["incident"])
        self.assertEqual(calls, [{}])

    def test_san_tools_are_denied(self):
        db = self.root / "maintenance.sqlite"
        set_account(db, "a", "mot-de-test-fictif", ANALYST, "san")
        token = login_user(db, "a", "mot-de-test-fictif")
        authorize(db, token, "document.search")
        for action in ("get_open_tickets", "create_ticket", "ticket.approve"):
            with self.subTest(action=action), self.assertRaises(PermissionError):
                authorize(db, token, action)

    def test_application_searches_the_corpus_with_the_user_group(self):
        from streamlit.testing.v1 import AppTest
        set_account(self.root / "maintenance.sqlite", "employe", "mot-de-test-fictif", EMPLOYEE, "finance")
        record = {"id": "cisa/p1", "source_id": "cisa", "title": "Guide CISA", "section": "Réponse", "page": 3,
                  "type": "texte", "text": "Isoler les systèmes touchés.", "attribution": "CISA",
                  "source_url": "https://example.org/guide.pdf", "document": "Guide CISA"}
        calls = []

        class Index:
            def __init__(self, indexed=True):
                self.db = SimpleNamespace(collection_exists=lambda name: indexed)

            def search(self, question, groups, **options):
                calls.append((groups, options["limit"], options["incident"]))
                return {"evidence": [record], "images": [], "sections": []}

        class Model(FixtureModels):
            versions = {"model": "fixture"}

            def __init__(self, *args):
                pass

            def answer(self, state):
                return {"status": "answered", "answer": "Isolez les systèmes.", "citations": ["cisa/p1"], "uncertainties": []}

            def intent(self, question):
                return Intent(incident=True)

            def verify(self, state):
                return Verdict(supported=True, supporting_citations=["cisa/p1"], reason="Soutenu.")

        def click(app, label):
            next(b for b in app.button if b.label == label).click().run()
            self.assertFalse(app.exception)
        with patch("cybersecassist.agent.model.LocalModel", Model):
            app = AppTest.from_file(APP_FILE, default_timeout=60).run()
            app.text_input[0].set_value("employe")
            app.text_input[1].set_value("mot-de-test-fictif")
            click(app, "Se connecter")
            self.assertFalse(any(c.label.startswith("Préparer") for c in app.checkbox))
            with patch("cybersecassist.web.corpus_source.get_index", lambda: Index(indexed=False)):
                click(app, "Rechercher sans générer")
            self.assertIn("pas encore indexé", app.error[0].value)
            with patch("cybersecassist.web.corpus_source.get_index", Index):
                click(app, "Rechercher sans générer")
                click(app, "Générer la réponse sourcée")
            shown = [t.value for t in app.text]
            self.assertIn("Isolez les systèmes.", shown)
            self.assertTrue(any("Incident reconnu" in i.value for i in app.info))
            self.assertIn("[1] Guide CISA › Réponse · p. 3", shown)
        # L’aperçu applique la même détection d’incident ; la réponse réutilise donc ses passages.
        self.assertEqual(calls, [(["finance"], 5, True)])


if __name__ == "__main__":
    unittest.main()
