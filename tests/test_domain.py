import os
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import yaml
from pydantic import ValidationError

from cybersecassist.domain import load_domain, read_domain
from cybersecassist.prompts import load_prompt
from cybersecassist.settings import DEFAULT_DOMAIN_FILE as DOMAIN_FILE, PROMPT_DIR, data_dir, env
from cybersecassist.security.accounts import ANALYST, EMPLOYEE, authorize, login_user, set_account
from cybersecassist.agent.graph import build_graph
from cybersecassist.agent.schemas import Plan
from tests.fixtures import FixtureModels


class DomainTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write_domain(self, **changes):
        data = yaml.safe_load(DOMAIN_FILE.read_text(encoding="utf-8"))
        for key, value in changes.items():
            section, _, field = key.partition("__")
            if field:
                data[section][field] = value
            else:
                data[section] = value
        location = self.root / f"domain-{secrets.token_hex(4)}.yaml"
        location.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
        return location

    def test_active_domain_is_complete(self):
        domain = load_domain()
        self.assertTrue(domain.corpus.path.is_file())
        self.assertEqual(domain.service.arguments, {domain.service.target_field: domain.service.target})
        self.assertLessEqual(len(domain.service.reads), 2)

    def test_invalid_domain_files_are_rejected(self):
        for changes in [{"unknown": 1}, {"service__group": "Pas Valide"}, {"prompts__answer": "../secret"},
                        {"service__reads": {"a": "1", "b": "2", "c": "3"}}]:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                read_domain(self.write_domain(**changes))

    def test_every_prompt_file_is_versioned_and_renders(self):
        domain = load_domain()
        for name in ("plan", "answer", "evidence_check", "boundary"):
            self.assertEqual(load_prompt(getattr(domain.prompts, name)).id, getattr(domain.prompts, name))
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

if __name__ == "__main__":
    unittest.main()
