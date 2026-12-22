import os
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from cybersecassist.security import signup
from tests.fixtures import APP_FILE, SanCase
from cybersecassist.security.accounts import authorize, login_user, logout, set_account


class SignupTests(SanCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "maintenance.sqlite"
        self.pw = secrets.token_urlsafe(18)

    def test_concurrent_first_signup_creates_one_manager(self):
        def join(name):
            return signup.register(self.db, name, self.pw, local_setup=True)
        names = ["premier", "second"]
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(join, names))
        self.assertCountEqual(results, [True, False])
        manager = login_user(self.db, names[results.index(True)], self.pw)
        waiting = names[results.index(False)]
        with self.assertRaises(PermissionError):
            login_user(self.db, waiting, self.pw)
        request = signup.pending_requests(self.db, manager)[0]["id"]
        signup.decide(self.db, manager, request, accept=True, group="atelier")
        member = login_user(self.db, waiting, self.pw)
        identity = authorize(self.db, member, "session")
        self.assertEqual((identity.role, identity.group), ("employee", "atelier"))
        self.assertIsNone(signup.pending_requests(self.db, member))
        with self.assertRaises(PermissionError):
            signup.decide(self.db, member, request, accept=True)
        with self.assertRaises(ValueError):
            signup.register(self.db, waiting.upper(), "un-autre-mot-de-passe")
        with self.assertRaises(PermissionError):
            login_user(self.db, waiting, "un-autre-mot-de-passe")
        logout(self.db, manager)
        with self.assertRaises(PermissionError):
            signup.pending_requests(self.db, manager)

    def test_server_install_gets_its_administrator_from_the_command_line(self):
        self.assertFalse(signup.register(self.db, "distant", self.pw, local_setup=False))
        set_account(self.db, "chef", self.pw, "analyst", "soc", admin=True)
        token = login_user(self.db, "chef", self.pw)
        self.assertEqual(signup.installation(self.db), "configured")
        self.assertEqual([r["login"] for r in signup.pending_requests(self.db, token)], ["distant"])

    def test_existing_operator_can_activate_and_decline(self):
        set_account(self.db, "ancien", self.pw, "employee", "atelier")
        token = login_user(self.db, "ancien", self.pw)
        self.assertFalse(signup.register(self.db, "demande", self.pw, local_setup=True))
        proof = signup.prepare_setup_file(self.db)
        with self.assertRaises(PermissionError):
            signup.claim_existing(self.db, token, b"incorrect")
        signup.claim_existing(self.db, token, proof.read_bytes())
        self.assertFalse(proof.exists())
        req = signup.pending_requests(self.db, token)[0]
        signup.decide(self.db, token, req["id"], accept=False)
        with self.assertRaises(PermissionError):
            login_user(self.db, req["login"], self.pw)
        self.assertEqual(authorize(self.db, token, "session").group, "atelier")

    def test_existing_installation_new_manager_requires_local_proof(self):
        set_account(self.db, "ancien", self.pw, "analyst", "san")
        proof = signup.prepare_setup_file(self.db).read_bytes()
        with self.assertRaises(PermissionError):
            signup.register(self.db, "nouveau", self.pw, local_setup=True, proof=b"incorrect")
        self.assertTrue(signup.register(self.db, "nouveau", self.pw, proof=proof))
        self.assertEqual(signup.pending_requests(self.db, login_user(self.db, "nouveau", self.pw)), [])
        self.assertIsNone(signup.pending_requests(self.db, login_user(self.db, "ancien", self.pw)))

    def test_signup_and_approval_from_streamlit(self):
        from streamlit.testing.v1 import AppTest
        def button(app, label):
            return next(b for b in app.button if b.label == label)
        def fill(app, label, value):
            next(f for f in app.text_input if f.label == label).set_value(value)
        def submit(app, name, confirm):
            fill(app, "Identifiant souhaité", name)
            fill(app, "Choisir un mot de passe", self.pw)
            fill(app, "Confirmer le mot de passe", confirm)
            button(app, "Créer mon compte").click().run()
            self.assertFalse(app.exception)
        with patch.dict(os.environ, {"CYBERSEC_DATA_DIR": self.temp.name}), patch("cybersecassist.web.accounts_ui._local_installation", return_value=True):
            admin = AppTest.from_file(APP_FILE, default_timeout=60).run()
            submit(admin, "admin", self.pw + "x")
            self.assertTrue(admin.error)
            submit(admin, "admin", self.pw)
            self.assertTrue(admin.text_area)
            member = AppTest.from_file(APP_FILE, default_timeout=60).run()
            submit(member, "test", self.pw)
            self.assertTrue(member.success)
            admin.run()
            button(admin, "Approuver l’inscription").click().run()
            self.assertFalse(admin.exception)
            fill(member, "Identifiant", "test")
            fill(member, "Mot de passe", self.pw)
            button(member, "Se connecter").click().run()
            self.assertFalse(member.exception)
            self.assertTrue(member.text_area)
            self.assertTrue(next(c for c in member.checkbox if c.label.startswith("Préparer")).disabled)
