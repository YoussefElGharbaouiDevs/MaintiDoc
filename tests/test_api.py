"""API complète : vraies sessions, vrai serveur MCP, vrai graphe d’approbation ; modèle et recherche simulés."""
import hashlib
import hmac
import io
import json
import os
import sqlite3
import sys
import time
import unittest
from contextlib import closing
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from PIL import Image

from cybersecassist.agent.schemas import Observation, Triage, Verdict
from cybersecassist.agent.assistant import Assistant
from cybersecassist.api import store
from cybersecassist.api.app import create_app
from cybersecassist.channels import whatsapp
from cybersecassist.security.accounts import set_account
from cybersecassist.services.incidents import seed, store as incidents
from cybersecassist.settings import DEFAULT_DOMAIN_FILE
from tests.test_analysis import message
from tests.test_threat import ThreatCase

PASSWORD = "mot-de-test-fictif"
HEADERS = {"X-Requested-With": "cybersecassist"}
GUIDE = {"id": "cisa/p1", "source_id": "cisa", "title": "Guide CISA", "section": "Réponse", "page": 3, "type": "texte",
         "text": "Isolate the workstation and reset the password.", "attribution": "CISA", "source_url": "https://example.org/g.pdf"}


class Model:
    """Réponses fixes ; le comportement du graphe, des outils et des droits reste réel."""
    triaged = {"incident": True, "category": "account_compromise", "impact": "limited", "scope": "one_user"}
    cite, seen = ["cisa/p1"], []

    def __init__(self, photo, check):
        self.versions = {"model": "factice"}

    def observe(self):
        return Observation(visible_text="paie@faux.test", summary="Email asking for credentials.")

    def triage(self, description):
        self.seen.append(description)
        return Triage(**self.triaged)

    def answer(self, state):
        self.seen.append(state)
        return {"status": "answered", "answer": "1. Changez le mot de passe. [cisa/p1]", "citations": self.cite, "uncertainties": []}

    def verify(self, state):
        return Verdict(supported=True, supporting_citations=self.cite, reason="Soutenu.")


class ApiCase(ThreatCase):
    def setUp(self):
        super().setUp()
        environment = patch.dict(os.environ, {"CYBERSEC_DOMAIN": str(DEFAULT_DOMAIN_FILE), "CYBERSEC_ALLOWED_HOSTS": "testserver",
                                              "WHATSAPP_ACCESS_TOKEN": "t", "WHATSAPP_PHONE_NUMBER_ID": "42",
                                              "WHATSAPP_APP_SECRET": "secret", "WHATSAPP_VERIFY_TOKEN": "verif"})
        environment.start()
        self.addCleanup(environment.stop)
        self.path = self.root / "security.sqlite"
        for login, role, group in (("employe", "employee", "finance"), ("voisin", "employee", "finance"), ("soc", "analyst", "soc"), ("rh", "analyst", "rh")):
            set_account(self.path, login, PASSWORD, role, group, admin=login == "soc")
        Model.triaged, Model.cite, Model.seen = dict(ApiCase.defaults), ["cisa/p1"], []
        self.searches, self.sent, self.voices = [], [], []

        def search(question, groups, **options):
            self.searches.append((question, groups, options))
            return {"evidence": [GUIDE], "images": [], "sections": []}

        def meta(request):
            if request.method == "POST":
                if request.url.path.endswith("/42/media"):
                    self.assertIn(b'name="messaging_product"\r\n\r\nwhatsapp', request.content)
                    self.assertIn(b"audio/ogg; codecs=opus", request.content)
                    self.assertIn(b"OggS-test", request.content)
                    return httpx.Response(200, json={"id": "123"})
                payload = json.loads(request.content)
                if payload["type"] == "audio":
                    self.assertTrue(request.url.path.endswith("/42/messages"))
                    self.voices.append((len(self.sent), payload))
                else:
                    self.sent.append(payload["text"]["body"])
                return httpx.Response(200, json={})
            if request.url.host == "graph.facebook.com":
                return httpx.Response(200, json={"url": "https://lookaside.fbsbx.com/m", "file_size": 10})
            return httpx.Response(200, content=png())
        self.app = create_app(search, Assistant(self.path, search, Model), httpx.MockTransport(meta))
        self.server = TestClient(self.app, headers=HEADERS)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)

    defaults = {"incident": True, "category": "account_compromise", "impact": "limited", "scope": "one_user"}

    def client(self, login):
        client = TestClient(self.app, headers=HEADERS)
        self.assertEqual(client.post("/api/login", json={"login": login, "password": PASSWORD}).status_code, 200)
        return client

    def ask(self, client, question="J’ai donné mon mot de passe", **files):
        sent = client.post("/api/messages", data={"question": question}, files=files or None)
        self.assertEqual(sent.status_code, 202, sent.text)
        for _ in range(200):
            result = client.get(f"/api/messages/{sent.json()['id']}").json()
            if result["status"] in ("done", "failed"):
                return result
            time.sleep(0.05)
        self.fail("Demande sans fin.")


def png(size=(300, 200)):
    buffer = io.BytesIO()
    Image.new("RGB", size, "white").save(buffer, "PNG")
    return buffer.getvalue()


class ApiTests(ApiCase):
    def test_answer_with_severity_sources_and_no_leaked_identifier(self):
        result = self.ask(self.client("employe"))["result"]
        self.assertEqual((result["severity"]["level"], result["category"], result["supported"]), ("medium", "account_compromise", True))
        self.assertEqual(result["answer"], "1. Changez le mot de passe.")
        self.assertEqual((result["sources"][0]["number"], result["sources"][0]["page"]), (1, 3))
        self.assertEqual(self.searches[0][1], ["finance"])
        self.assertTrue(self.searches[0][2]["incident"])
        self.assertNotIn("credentials", self.searches[0][0])
        self.assertNotIn("focus", self.searches[0][2])  # Question écrite par la personne : cherchée telle quelle.

    def test_eml_and_screenshot_reach_the_model_as_data(self):
        client = self.client("employe")
        Model.cite = ["SOUMISSION"]
        result = self.ask(client, "", email=("mail.eml", message().as_bytes(), "message/rfc822"))["result"]
        self.assertEqual((result["email"]["verdict"], result["sources"][0]["kind"]), ("strong_indicators", "submission"))
        self.assertTrue(result["incident"])
        Model.cite, Model.triaged = ["CAPTURE", "cisa/p1"], {**self.defaults, "category": "phishing", "impact": "none_observed"}
        result = self.ask(client, "Est-ce normal ?", image=("c.png", png(), "image/png"))["result"]
        self.assertEqual([s["kind"] for s in result["sources"]], ["submission", "passage"])
        self.assertEqual(result["capture"]["kind"], "capture")
        self.assertEqual(self.searches[-1][2]["focus"], "received")
        self.assertIn("credentials", result["observation"]["summary"])
        self.assertIn("credentials", self.searches[-1][0])
        Model.triaged = {**self.defaults, "category": "ransomware"}
        self.ask(client, "Tous nos fichiers sont chiffrés")
        self.assertNotIn("focus", self.searches[-1][2])
        self.ask(client, "Que faire ?", image=("c.png", png(), "image/png"))
        self.assertEqual(self.searches[-1][2]["focus"], "ransomware")

    def test_cve_question_reads_local_snapshots_through_mcp(self):
        Model.triaged = {**self.defaults, "incident": False, "category": "vulnerability_exposure"}
        Model.cite = ["OUTIL-check_kev"]
        result = self.ask(self.client("employe"), "CVE-2024-3400 est-elle exploitée ?")["result"]
        self.assertEqual([t["name"] for t in result["tools"]], ["check_kev", "lookup_cve", "get_epss"])
        self.assertTrue(result["tools"][0]["result"]["results"][0]["listed"])
        self.assertIsNone(result["severity"])
        self.assertEqual(result["sources"][0]["kind"], "tool")

    def test_ticket_needs_an_analyst_and_the_exact_content(self):
        employee, soc = self.client("employe"), self.client("soc")
        asked = self.ask(employee)
        draft_id = employee.post(f"/api/messages/{asked['id']}/report").json()["draft_id"]
        self.assertEqual(employee.post(f"/api/messages/{asked['id']}/report").status_code, 422)
        draft = soc.get("/api/drafts?pending=true").json()["drafts"][0]
        self.assertEqual((draft["id"], draft["reporter"]), (draft_id, "employe"))
        approve = f"/api/drafts/{draft_id}/approve"
        self.assertEqual(employee.post(approve, json={"digest": draft["digest"]}).status_code, 403)
        self.assertEqual(self.client("rh").post(approve, json={"digest": draft["digest"]}).status_code, 403)
        changed = soc.patch(f"/api/drafts/{draft_id}", json={"severity": "high"}).json()["digest"]
        self.assertEqual(soc.post(approve, json={"digest": draft["digest"]}).status_code, 422)
        self.assertEqual(incidents.incidents(self.path, soc.cookies["cybersecassist_session"]), [])
        self.assertEqual(soc.post(approve, json={"digest": changed}).json()["status"], "open")
        self.assertEqual(soc.post(approve, json={"digest": changed}).status_code, 422)
        found = soc.get("/api/incidents").json()["incidents"]
        self.assertEqual([(i["severity"], i["reporter"]) for i in found], [("high", "employe")])
        self.assertEqual(employee.patch(f"/api/incidents/{found[0]['id']}", json={"status": "closed"}).status_code, 403)
        self.assertEqual(soc.patch(f"/api/incidents/{found[0]['id']}", json={"status": "closed"}).status_code, 200)

    def test_replayed_approval_returns_the_same_ticket_and_edits_void_it(self):
        token = self.client("soc").cookies["cybersecassist_session"]
        body = {"title": "Titre", "description": "Texte", "category": "phishing", "severity": "low", "evidence": []}
        draft_id = incidents.submit(self.path, token, body)
        digest = incidents.draft(self.path, token, draft_id)["digest"]
        grant = incidents.approve(self.path, token, draft_id, digest)
        with self.assertRaises(PermissionError):
            incidents.create(self.path, token, draft_id, **{**body, "severity": "high"}, approval_token=grant)
        first = incidents.create(self.path, token, draft_id, **body, approval_token=grant)
        self.assertEqual(incidents.create(self.path, token, draft_id, **body, approval_token=grant), first)
        other = incidents.submit(self.path, token, body)
        grant = incidents.approve(self.path, token, other, incidents.draft(self.path, token, other)["digest"])
        incidents.edit(self.path, token, other, {"title": "Autre"})
        with self.assertRaises(PermissionError):
            incidents.create(self.path, token, other, **body, approval_token=grant)

    def test_people_only_see_what_concerns_them(self):
        seed.seed(self.path)
        employee, neighbour = self.client("employe"), self.client("voisin")
        asked = self.ask(employee)
        self.assertEqual(neighbour.get(f"/api/messages/{asked['id']}").status_code, 404)
        self.assertEqual(neighbour.post(f"/api/messages/{asked['id']}/report").status_code, 404)
        employee.post(f"/api/messages/{asked['id']}/report")
        self.assertEqual(neighbour.get("/api/drafts").json()["drafts"], [])
        self.assertEqual(neighbour.get("/api/incidents").json()["incidents"], [])
        groups = {i["group"] for i in self.client("rh").get("/api/incidents").json()["incidents"]}
        self.assertEqual(groups, {"rh"})
        self.assertEqual(len(self.client("soc").get("/api/incidents").json()["incidents"]), 60)

    def test_requests_are_refused_without_session_header_or_known_host(self):
        self.assertEqual(self.server.get("/api/messages").status_code, 401)
        plain = TestClient(self.app)
        self.assertEqual(plain.post("/api/login", json={"login": "soc", "password": PASSWORD}).status_code, 403)
        self.assertEqual(self.server.get("/api/health", headers={"Host": "attaquant.test"}).status_code, 400)
        client = self.client("employe")
        self.assertEqual(client.post("/api/messages", data={"question": "x"}, files={"email": ("a.exe", b"x")}).status_code, 422)
        self.assertEqual(client.post("/api/messages", data={"question": "x"}, files={"image": ("a.png", b"GIF89a")}).status_code, 422)
        self.assertEqual(client.post("/api/messages", data={"question": " "}).status_code, 422)
        self.assertEqual(client.get("/api/admin/signups").status_code, 403)
        cookie = self.server.post("/api/login", json={"login": "soc", "password": PASSWORD}).headers["set-cookie"].lower()
        self.assertTrue("httponly" in cookie and "samesite=strict" in cookie)

    def test_stored_content_is_encrypted_and_model_errors_are_explained(self):
        client = self.client("employe")
        self.ask(client, "Question très secrète")
        for name in ("assistant.sqlite",):
            self.assertNotIn("très secrète".encode(), (self.root / name).read_bytes())
        with patch.object(Model, "answer", side_effect=httpx.ConnectError("refus")):
            failed = self.ask(client)
        self.assertEqual((failed["status"], "API du modèle" in failed["stage"]), ("failed", True))
        self.assertEqual(client.post(f"/api/messages/{failed['id']}/report").status_code, 422)

    def test_unfinished_requests_are_closed_at_startup_and_old_ones_deleted(self):
        identifier = store.add(self.path, "u", {"question": "x"})
        store.set_draft(self.path, identifier, "…")
        store.interrupt_unfinished(self.path)
        closed = store.get(self.path, "u", identifier)
        self.assertEqual((closed["status"], closed["draft_id"]), ("failed", None))
        with closing(sqlite3.connect(self.root / "assistant.sqlite")) as db, db:
            db.execute("UPDATE messages SET created=0")
        store.add(self.path, "u", {"question": "y"})
        with self.assertRaises(LookupError):
            store.get(self.path, "u", identifier)

    def test_ordinary_email_without_a_clue_is_not_labelled_phishing(self):
        Model.triaged = {"incident": False, "category": "other_unclear", "impact": "none_observed", "scope": "one_user"}
        ordinary = b"From: Sara <sara@exemple.ma>\nTo: moi@exemple.ma\nSubject: Planning\n\nVoici le planning de lundi."
        self.assertEqual(self.ask(self.client("employe"), "Est-ce normal ?", email=("a.eml", ordinary))["result"]["category"], "other_unclear")
        hostile = ordinary.replace(b"Voici", b"Validez sur http://192.0.2.7/connexion sous 24 heures. Voici")
        self.assertEqual(self.ask(self.client("employe"), "Est-ce normal ?", email=("a.eml", hostile))["result"]["category"], "phishing")

    def test_damaged_or_oversized_uploads_are_refused(self):
        client = self.client("employe")
        broken = bytearray(png())
        broken[37:41] = b"\xf4\xe9\x13p"
        for content in (bytes(broken), png()[:60], b"GIF89a", b""):
            refused = client.post("/api/messages", data={"question": "x"}, files={"image": ("a.png", content)})
            self.assertEqual(refused.status_code, 422, content[:8])
        self.assertEqual(client.post("/api/messages", content=iter([b"x" * 10])).status_code, 411)

    def test_dictation_returns_text_and_keeps_nothing(self):
        client = self.client("employe")
        sound = {"audio": ("q.wav", b"RIFF....WAVE", "audio/wav")}
        with patch("cybersecassist.agent.speech.transcribe", return_value="Bonjour") as heard:
            self.assertEqual(self.server.post("/api/transcriptions", files=sound).status_code, 401)
            heard.assert_not_called()
            self.assertEqual(client.post("/api/transcriptions", files=sound).json(), {"text": "Bonjour"})
            self.assertEqual(client.get("/api/messages").json()["messages"], [])
            heard.side_effect = RuntimeError("Indisponible.")
            self.assertEqual(client.post("/api/transcriptions", files=sound).status_code, 503)
        self.assertEqual(client.post("/api/transcriptions", files={"audio": ("q.wav", b"texte", "audio/wav")}).status_code, 422)

    @unittest.skipIf(sys.platform == "win32", "Sous Windows, la clé est créée et protégée par le compte.")
    def test_server_does_not_start_without_a_key(self):
        with patch.dict(os.environ, {"CYBERSEC_DATA_DIR": str(self.root / "sans-cle")}):
            os.environ.pop("CYBERSEC_DATA_KEY", None)
            with self.assertRaises(RuntimeError), TestClient(create_app(lambda *a, **k: None)):
                pass

    def test_first_administrator_only_from_the_machine_itself(self):
        with patch.dict(os.environ, {"CYBERSEC_DATA_DIR": str(self.root / "neuf")}):
            app = create_app(lambda *a, **k: None)
            body = {"login": "premier", "password": PASSWORD}
            with TestClient(app, headers=HEADERS, client=("127.0.0.1", 5)) as local:
                self.assertFalse(local.post("/api/signup", json=body, headers={"X-Forwarded-For": "8.8.8.8"}).json()["ready"])
                self.assertTrue(local.post("/api/signup", json={**body, "login": "second"}).json()["ready"])
                self.assertEqual(local.get("/api/me").json()["waiting_accounts"], 1)


class WhatsAppTests(ApiCase):
    def setUp(self):
        super().setUp()
        voice = patch.object(whatsapp, "synthesize", return_value=b"OggS-test")
        self.speech = voice.start()
        self.addCleanup(voice.stop)

    def deliver(self, identifier, text=None, secret="secret", **extra):
        item = {"id": identifier, "from": "212600000001", "type": "text", "text": {"body": text}, **extra}
        body = json.dumps({"entry": [{"changes": [{"value": {"metadata": {"phone_number_id": "42"}, "messages": [item]}}]}]}).encode()
        signature = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return self.server.post("/channels/whatsapp/webhook", content=body, headers={"X-Hub-Signature-256": signature}).status_code

    def wait(self, count, voices=0):
        for _ in range(200):
            if len(self.sent) >= count and len(self.voices) >= voices:
                return
            time.sleep(0.05)
        self.fail(f"{len(self.sent)} textes, {len(self.voices)} vocaux")

    def test_verification_and_signature(self):
        url = "/channels/whatsapp/webhook?hub.mode=subscribe&hub.challenge=123&hub.verify_token="
        self.assertEqual(self.server.get(url + "verif").text, "123")
        self.assertEqual(self.server.get(url + "faux").status_code, 403)
        self.assertEqual(self.deliver("a", "bonjour", secret="autre"), 403)
        self.assertEqual(self.sent, [])

    def test_only_signed_calls_reach_call_manager(self):
        payload = {"entry": [{"changes": [{"field": "calls", "value": {
            "metadata": {"phone_number_id": "42"}, "calls": [{"id": "x", "event": "terminate"}]}}]}]}
        body = json.dumps(payload).encode()
        signature = "sha256=" + hmac.new(b"secret", body, hashlib.sha256).hexdigest()
        with patch.object(self.app.state.calls, "receive") as receive:
            for data, expected in [(body + b" ", 403), (body, 200)]:
                response = self.server.post("/channels/whatsapp/webhook", content=data, headers={"X-Hub-Signature-256": signature})
                self.assertEqual(response.status_code, expected)
            receive.assert_called_once_with(payload, whatsapp.settings())

    def test_verification_does_not_enable_an_incomplete_channel(self):
        url = "/channels/whatsapp/webhook?hub.mode=subscribe&hub.challenge=123&hub.verify_token=verif"
        with patch.dict(os.environ, {"WHATSAPP_ACCESS_TOKEN": ""}):
            self.assertEqual(self.server.get(url).text, "123")
            self.assertEqual(self.deliver("incomplete", "bonjour"), 403)
            self.assertIsNone(whatsapp.settings())
        with patch.dict(os.environ, {"WHATSAPP_VERIFY_TOKEN": ""}):
            self.assertEqual(self.server.get(url).status_code, 403)

    def test_refusal_logs_the_code_without_the_phone_number(self):
        reply = httpx.Response(400, json={"error": {"code": 131030, "message": "212600000001 refusé"}}, request=httpx.Request("POST", "https://graph.facebook.com"))
        refusal = httpx.HTTPStatusError("212600000001", request=reply.request, response=reply)
        with patch.object(whatsapp.Client, "send", side_effect=refusal), self.assertLogs("cybersecassist", "WARNING") as logs:
            self.assertEqual(self.deliver("refus", "bonjour"), 200)
        self.assertIn("code 131030", logs.output[0])
        self.assertNotIn("212600000001", logs.output[0])

    def test_failed_delivery_is_logged_without_the_phone_number(self):
        status = {"id": "x", "recipient_id": "212600000001", "status": "failed", "errors": [{"code": 131042, "title": "212600000001"}]}
        payload = {"entry": [{"changes": [{"value": {"metadata": {"phone_number_id": "42"}, "statuses": [status]}}]}]}
        client = whatsapp.Client(whatsapp.settings())
        with self.assertLogs("cybersecassist", "WARNING") as logs:
            whatsapp.handle(None, payload, client, None, None)
        self.assertIn("131042", logs.output[0])
        self.assertNotIn("212600000001", logs.output[0])

    def test_link_ask_report_and_no_approval_by_chat(self):
        self.deliver("m1", "J’ai un problème")
        self.assertIn("pas lié", self.sent[-1])
        self.assertEqual(Model.seen, [])
        code = self.client("employe").post("/api/whatsapp/code").json()["code"]
        self.deliver("m2", f"lier {code.lower()}")
        self.assertIn("Compte lié", self.sent[-1])
        self.deliver("m3", f"LIER {code}")
        self.assertIn("inconnu ou expiré", self.sent[-1])
        self.deliver("m4", "J’ai donné mon mot de passe")
        self.deliver("m4", "J’ai donné mon mot de passe")  # Livraison en double.
        self.wait(5, voices=1)
        self.assertEqual(self.voices, [(5, {"messaging_product": "whatsapp", "to": "212600000001",
                                           "type": "audio", "audio": {"id": "123", "voice": True}})])
        self.speech.assert_called_once()
        self.assertIn("Changez le mot de passe", self.speech.call_args.args[0])
        self.assertNotIn("Guide CISA", self.speech.call_args.args[0])
        self.assertIn("gravité proposée : moyenne", self.sent[4])
        self.assertIn("Guide CISA, p. 3", self.sent[4])
        self.deliver("m5", "signaler")
        self.assertIn("Signalement transmis", self.sent[-1])
        self.deliver("m6", "signaler")
        self.assertIn("Rien à signaler", self.sent[-1])
        draft = self.client("soc").get("/api/drafts").json()["drafts"][0]
        self.assertEqual((draft["channel"], draft["status"], draft["reporter"]), ("whatsapp", "pending", "employe"))
        self.assertNotIn(b"212600000001", (self.root / "assistant.sqlite").read_bytes())

    def test_image_message_is_cleaned_and_analyzed(self):
        code = self.client("employe").post("/api/whatsapp/code").json()["code"]
        self.deliver("i1", f"LIER {code}")
        self.deliver("i2", type="image", image={"id": "99", "caption": "C’est quoi ?"})
        self.wait(3, voices=1)
        self.assertIn("Email asking for credentials.", self.searches[-1][0])
        self.deliver("i3", type="image", image={"id": "../secret"})
        self.assertIn("Média inconnu", self.sent[-1])

    def test_voice_message_becomes_a_question(self):
        with patch.object(whatsapp, "transcribe", return_value="J’ai donné mon mot de passe") as heard:
            self.deliver("v1", type="audio", audio={"id": "99"})
            heard.assert_not_called()
            self.deliver("v2", f"LIER {self.client('employe').post('/api/whatsapp/code').json()['code']}")
            self.deliver("v3", type="audio", audio={"id": "99"})
            self.wait(4, voices=1)
        self.assertIn("J’ai compris : « J’ai donné mon mot de passe »", self.sent[2])
        self.assertIn("gravité proposée", self.sent[3])
        self.assertEqual(self.voices[0][0], 4)

    def test_written_reply_survives_audio_failure(self):
        outcome = {"error": None, "result": {"answer": "Étape de test", "severity": None, "uncertainties": [],
                                             "incident": False, "sources": []}}
        def meta(request):
            if request.url.path.endswith("/media"):
                return httpx.Response(400, json={"error": {"code": 131053, "message": "212600000001"}})
            self.sent.append(json.loads(request.content)["text"]["body"])
            return httpx.Response(200, json={})

        client = whatsapp.Client(whatsapp.settings(), httpx.MockTransport(meta))
        with self.assertLogs("cybersecassist", "WARNING") as logs:
            whatsapp._answer(client, "212600000001", outcome)
        self.assertIn("131053", logs.output[0])
        self.assertNotIn("212600000001", logs.output[0])
        self.speech.return_value = None
        whatsapp._answer(client, "212600000001", outcome)
        self.assertEqual(self.sent, ["Étape de test"] * 2)

    def test_full_queue_is_answered(self):
        code = self.client("employe").post("/api/whatsapp/code").json()["code"]
        self.deliver("q1", f"LIER {code}")
        with patch("cybersecassist.api.jobs.WAITING_LIMIT", 0):
            self.deliver("q2", "J’ai donné mon mot de passe")
        self.wait(3)
        self.assertIn("Trop de demandes", self.sent[-1])
        self.speech.assert_not_called()

    def test_media_host_is_restricted(self):
        plain = whatsapp.Client(whatsapp.settings(), httpx.MockTransport(
            lambda request: httpx.Response(200, json={"url": "http://lookaside.fbsbx.com/m", "file_size": 1})))
        with self.assertRaises(ValueError):
            plain.media("1")
        client = whatsapp.Client(whatsapp.settings(), httpx.MockTransport(
            lambda request: httpx.Response(200, json={"url": "http://169.254.169.254/latest", "file_size": 1})))
        with self.assertRaises(ValueError):
            client.media("1")


if __name__ == "__main__":
    unittest.main()
