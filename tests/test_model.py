"""Client de l’API du modèle : requête envoyée, masquage, quota, erreurs et réglages. Aucun appel réseau."""
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from PIL import Image
from pydantic import ValidationError

from cybersecassist.agent import model
from cybersecassist.settings import DEFAULT_DOMAIN_FILE, DEFAULT_MODEL, api_url, load_env_file, model_name

KEY = "cle-factice"


def png():
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), "red").save(buffer, "PNG")
    return buffer.getvalue()


def reply(content, status=200, **headers):
    body = {"choices": [{"message": {"content": content}}]} if status == 200 else {"error": content}
    return httpx.Response(status, json=body, headers=headers)


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.responses, self.requests = [], []

        def post(url, json=None, headers=None, timeout=None):
            self.requests.append({"url": url, "json": json, "headers": headers, "timeout": timeout})
            response = self.responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return response
        environment = patch.dict(os.environ, {"CYBERSEC_DOMAIN": str(DEFAULT_DOMAIN_FILE), "GROQ_API_KEY": KEY})
        environment.start()
        self.addCleanup(environment.stop)
        for name in ("CYBERSEC_MODEL", "CYBERSEC_API_URL", "MAINTIDOC_MODEL"):
            os.environ.pop(name, None)
        for target, name, value in ((model.httpx, "post", post), (model.time, "sleep", self.sleep)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.slept = []

    def sleep(self, seconds):
        self.slept.append(seconds)

    def sent(self):
        return json.dumps([r["json"] for r in self.requests], ensure_ascii=False)

    def test_request_carries_schema_image_and_key_in_the_header_only(self):
        self.responses = [reply('{"visible_text": "x", "summary": "y"}'), reply('<think>ok</think>{"incident": true}')]
        api = model.ApiModel(png())
        self.assertEqual(api.observe().summary, "y")
        self.assertTrue(api.intent("J’ai cliqué").incident)
        first = self.requests[0]
        self.assertEqual(first["url"], "https://api.groq.com/openai/v1/chat/completions")
        self.assertEqual(first["headers"]["Authorization"], f"Bearer {KEY}")
        self.assertNotIn(KEY, self.sent())
        self.assertEqual((first["json"]["model"], first["json"]["reasoning_effort"]), (DEFAULT_MODEL, "none"))
        self.assertIn("visible_text", first["json"]["response_format"]["json_schema"]["schema"]["properties"])
        text, image = first["json"]["messages"][1]["content"]
        self.assertTrue(image["image_url"]["url"].startswith("data:image/png;base64,"))
        self.assertIsInstance(self.requests[1]["json"]["messages"][1]["content"], str)

    def test_reasoning_option_is_sent_only_to_qwen(self):
        self.responses = [reply('{"incident": true}')]
        with patch.dict(os.environ, {"CYBERSEC_MODEL": "openai/gpt-oss-120b"}):
            model.ApiModel().intent("x")
        self.assertNotIn("reasoning_effort", self.requests[0]["json"])

    def test_personal_data_never_leaves_but_evidence_does(self):
        private = "mot de passe : Azerty!99, carte 4111 1111 1111 1111, tél 06 12 34 56 78, jean.dupont@paypa1.test"
        link = "https://paypa1.test/login?user=jean&token=SECRET42"
        guide = {"id": "g/1", "type": "texte", "text": "Report to report@cisa.gov or call 1-844-729-2472."}
        tool = {"id": "OUTIL-get_epss", "type": "mcp", "text": '{"epss": 0.123456789012, "date": "2026-12-24 10:11"}', "section": f'{{"urls": ["{link}"]}}'}
        email = {"id": "SOUMISSION", "type": "observation", "text": f"{private} {link}"}
        state = {"question": f"Est-ce un piège ? {private} {link}", "search": {"evidence": [guide], "images": []}, "records": [tool],
                 "submission": email, "observation": {"visible_text": private, "summary": link},
                 "answer": {"status": "answered", "answer": "Oui.", "citations": ["g/1", "SOUMISSION", "OUTIL-get_epss"], "uncertainties": []}}
        self.responses = [reply('{"incident": true}'),
                          reply('{"incident": true, "category": "phishing", "impact": "limited", "scope": "one_user"}'),
                          reply(json.dumps({**state["answer"], "answer": ["Oui."]})), reply('{"supported": true, "supporting_citations": ["g/1"], "reason": "Oui."}')]
        api = model.ApiModel()
        api.intent(state["question"])
        api.triage(state["question"])
        api.answer(state)
        api.verify(state)
        self.assertEqual(len(self.requests), 4)
        for secret in ("Azerty", "4111", "06 12", "jean", "SECRET42"):
            self.assertNotIn(secret, self.sent())
        for kept in ("paypa1.test", "report@cisa.gov", "1-844-729-2472", "0.123456789012", "2026-12-24 10:11"):
            self.assertIn(kept, self.sent())
        self.assertIn("Azerty", state["submission"]["text"])  # L’original, local, n’est pas modifié.

    def test_quota_waits_as_asked_and_checks_the_session_again(self):
        checks = []
        self.responses = [reply({"code": "rate_limit_exceeded"}, 429, **{"retry-after": "7"}), httpx.ConnectError("coupure"), reply('{"incident": false}')]
        api = model.ApiModel(check_session=lambda: checks.append(1))
        self.assertFalse(api.intent("x").incident)
        self.assertEqual((self.slept, len(checks), api.calls), ([7.0, 4.0], 3, 1))

    def test_a_long_quota_wait_stops_at_once_with_a_clear_message(self):
        self.responses = [reply({}, 429, **{"retry-after": "3600"})]
        with self.assertRaisesRegex(RuntimeError, "quota"):
            model.ApiModel().intent("x")
        self.assertEqual((self.slept, len(self.requests)), ([], 1))

    def test_errors_are_explained_without_the_key_or_the_response_body(self):
        for status, body, expected in ((401, {"message": f"bad {KEY}"}, "GROQ_API_KEY"), (413, {"message": KEY}, "trop longue"),
                                       (400, {"message": KEY, "code": "model_not_found"}, "CYBERSEC_MODEL")):
            self.responses = [reply(body, status)]
            with self.subTest(status), self.assertRaisesRegex(RuntimeError, expected) as caught:
                model.ApiModel().intent("x")
            self.assertNotIn(KEY, str(caught.exception))
        self.responses = [httpx.ReadTimeout("lent")] * 3
        with self.assertRaises(TimeoutError):
            model.ApiModel().intent("x")
        self.responses = [reply({}, 503)] * 3
        with self.assertRaisesRegex(RuntimeError, "indisponible"):
            model.ApiModel().intent("x")

    def test_output_that_breaks_the_schema_is_a_validation_error(self):
        for response in (reply({"code": "json_validate_failed"}, 400), reply(""), reply('{"incident": ')):
            self.responses = [response]
            with self.assertRaises(ValidationError):
                model.ApiModel().intent("x")

    def test_call_budget_stops_the_seventh_call(self):
        self.responses = [reply('{"incident": true}')] * 7
        api = model.ApiModel()
        for _ in range(model.CALLS):
            api.intent("x")
        with self.assertRaises(TimeoutError):
            api.intent("x")

    def test_settings_need_a_key_and_https(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": ""}), self.assertRaisesRegex(RuntimeError, "GROQ_API_KEY"):
            model.ApiModel()
        with patch.dict(os.environ, {"CYBERSEC_API_URL": "http://api.example.org/v1"}), self.assertRaises(ValueError):
            api_url()
        self.assertEqual(model_name(), DEFAULT_MODEL)

    def test_env_file_fills_only_what_is_missing(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"GROQ_API_KEY": "du-shell"}):
            path = Path(folder) / ".env"
            path.write_text("GROQ_API_KEY=du-fichier\nCYBERSEC_MODEL=autre/modele\nCYBERSEC_API_URL=\n", encoding="utf-8")
            load_env_file(path)
            self.assertEqual((os.environ["GROQ_API_KEY"], model_name()), ("du-shell", "autre/modele"))
            self.assertNotIn("CYBERSEC_API_URL", os.environ)


if __name__ == "__main__":
    unittest.main()
