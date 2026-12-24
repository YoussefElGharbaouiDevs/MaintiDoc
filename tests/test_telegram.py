import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from PIL import Image

from cybersecassist.api import store
from cybersecassist.channels import telegram
from cybersecassist.security.accounts import registry, set_account


def _png_bytes():
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), "red").save(buf, "PNG")
    return buf.getvalue()


class FakeTelegramClient:
    def __init__(self, file_bytes=b""):
        self.sent, self.voices = [], []
        self._file_bytes = file_bytes

    def send(self, chat_id, text):
        self.sent.append((chat_id, text))

    def send_voice(self, chat_id, sound):
        self.voices.append((chat_id, sound))

    def file_bytes(self, file_id):
        return self._file_bytes


class FakeJobs:
    def __init__(self):
        self.submitted = []

    def submit(self, identifier, token, question, email, photo, done):
        self.submitted.append((identifier, question, photo))
        done({"result": {
            "severity": {"label": "Moyenne"}, "category_label": "Hameçonnage",
            "answer": "Ne cliquez pas sur le lien.", "sources": [], "uncertainties": [], "incident": True,
        }, "error": None})


class TelegramTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "security.sqlite"
        self.env = patch.dict(os.environ, {"CYBERSEC_DATA_DIR": str(self.root)})
        self.env.start()
        self.addCleanup(self.env.stop)
        set_account(self.path, "alice", "StrongPass!123", "employee", "soc")
        with registry(self.path) as db:
            self.uid = db.execute("SELECT uid FROM users WHERE login='alice'").fetchone()["uid"]

    def test_link_ask_photo_report_dedupe_and_unlink(self):
        client = FakeTelegramClient(file_bytes=_png_bytes())
        jobs = FakeJobs()
        reported = []

        def report(token, uid):
            reported.append(uid)
            return "draft-1"

        # Unlinked user is prompted to link and never hits jobs.
        telegram.handle_update(self.path, {
            "update_id": 1, "message": {"chat": {"id": 42, "type": "private"}, "text": "hello"},
        }, client, jobs, report)
        self.assertIn("LIER", client.sent[-1][1])
        self.assertEqual(jobs.submitted, [])

        # Link with valid code.
        code = telegram.new_code(self.path, self.uid)
        telegram.handle_update(self.path, {
            "update_id": 2, "message": {"chat": {"id": 42, "type": "private"}, "from": {"username": "alice_tg"}, "text": f"LIER {code}"},
        }, client, jobs, report)
        self.assertEqual(telegram.linked_label(self.path, self.uid), "@alice_tg")
        self.assertIn("Compte lié", client.sent[-1][1])

        # Duplicate update_id is ignored.
        telegram.handle_update(self.path, {
            "update_id": 2, "message": {"chat": {"id": 42, "type": "private"}, "text": "ignored"},
        }, client, jobs, report)
        self.assertEqual(jobs.submitted, [])

        # Text question reaches jobs and replies with formatted answer.
        telegram.handle_update(self.path, {
            "update_id": 3, "message": {"chat": {"id": 42, "type": "private"}, "text": "Est-ce du phishing ?"},
        }, client, jobs, report)
        self.assertEqual(len(jobs.submitted), 1)
        self.assertIn("Ne cliquez pas sur le lien.", client.sent[-1][1])

        # Photo picks largest size and cleans image.
        telegram.handle_update(self.path, {
            "update_id": 4, "message": {
                "chat": {"id": 42, "type": "private"},
                "caption": "Capture suspecte",
                "photo": [
                    {"file_id": "small", "width": 10, "height": 10, "file_size": 100},
                    {"file_id": "big", "width": 64, "height": 64, "file_size": 500},
                ],
            },
        }, client, jobs, report)
        self.assertEqual(len(jobs.submitted), 2)
        self.assertIsNotNone(jobs.submitted[1][2])

        # SIGNALER reports draft ticket.
        telegram.handle_update(self.path, {
            "update_id": 5, "message": {"chat": {"id": 42, "type": "private"}, "text": "SIGNALER"},
        }, client, jobs, report)
        self.assertEqual(reported, [self.uid])
        self.assertIn("Signalement transmis", client.sent[-1][1])

        # Group messages are ignored.
        before = len(client.sent)
        telegram.handle_update(self.path, {
            "update_id": 6, "message": {"chat": {"id": -100, "type": "group"}, "text": "secret?"},
        }, client, jobs, report)
        self.assertEqual(len(client.sent), before)

        # Unlink from chat.
        telegram.handle_update(self.path, {
            "update_id": 7, "message": {"chat": {"id": 42, "type": "private"}, "text": "/unlink"},
        }, client, jobs, report)
        self.assertIsNone(telegram.linked_label(self.path, self.uid))

    def test_voice_message_is_transcribed_only_for_a_linked_account(self):
        client, jobs = FakeTelegramClient(file_bytes=b"OggS"), FakeJobs()
        said = {"chat": {"id": 42, "type": "private"}, "voice": {"file_id": "v", "duration": 4}}
        with patch.object(telegram, "transcribe", return_value="J’ai cliqué {ici}") as heard, patch.object(telegram, "synthesize", return_value=b"voix") as spoken:
            telegram.handle_update(self.path, {"update_id": 1, "message": said}, client, jobs, None)
            heard.assert_not_called()
            telegram.link(self.path, 42, telegram.new_code(self.path, self.uid))
            telegram.handle_update(self.path, {"update_id": 2, "message": said}, client, jobs, None)
            self.assertEqual(jobs.submitted[0][1], "J’ai cliqué {ici}")
            self.assertIn("J’ai compris : « J’ai cliqué {ici} »", client.sent[-2][1])
            self.assertIn("Ne cliquez pas", client.sent[-1][1])
            self.assertEqual(client.voices, [(42, b"voix")])
            self.assertIn("Gravité moyenne", spoken.call_args[0][0])
            long = {**said, "voice": {"file_id": "v", "duration": 600}}
            telegram.handle_update(self.path, {"update_id": 3, "message": long}, client, jobs, None)
            self.assertIn("2 minutes", client.sent[-1][1])
            heard.side_effect = RuntimeError("Transcription indisponible.")
            telegram.handle_update(self.path, {"update_id": 4, "message": said}, client, jobs, None)
        self.assertEqual(client.sent[-1][1], "Transcription indisponible.")
        self.assertEqual(len(jobs.submitted), 1)

    def test_spoken_reply_only_after_a_voice_question_and_never_instead_of_text(self):
        client = FakeTelegramClient()
        result = {"severity": None, "category_label": "Question", "answer": "1. Changez-le.", "sources": [], "uncertainties": [], "incident": False}
        with patch.object(telegram, "synthesize", return_value=None) as spoken:
            telegram._answer(client, 1, {"result": result, "error": None}, False)
            telegram._answer(client, 1, {"result": None, "error": "Quota."}, True)
            spoken.assert_not_called()
            telegram._answer(client, 1, {"result": result, "error": None}, True)
        self.assertEqual((len(client.sent), client.voices), (3, []))

    def test_voice_is_uploaded_to_telegram_as_a_file(self):
        seen = []

        def server(request):
            seen.append((request.url.path, request.read()))
            return httpx.Response(200, json={"ok": True, "result": {}})
        client = telegram.Client({"TOKEN": "t"}, httpx.MockTransport(server))
        self.addCleanup(client.close)
        client.send_voice(42, b"OggS-contenu")
        self.assertEqual(seen[0][0], "/bott/sendVoice")
        self.assertIn(b"OggS-contenu", seen[0][1])
        self.assertIn(b'name="chat_id"', seen[0][1])

    def test_chunks_long_messages(self):
        parts = telegram._chunks("ligne\n" * 1000, limit=100)
        self.assertTrue(all(len(p) <= 100 for p in parts))
        self.assertGreater(len(parts), 5)

    def test_whatsapp_and_telegram_links_are_isolated(self):
        code = telegram.new_code(self.path, self.uid)
        self.assertTrue(telegram.link(self.path, 99, code, "Bob"))
        with store.database(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM links").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM telegram_links").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
