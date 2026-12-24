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
from cybersecassist.settings import DEFAULT_DOMAIN_FILE, DEFAULT_GEMINI_MODEL, DEFAULT_MODEL, api_url, data_warning, destinations, load_env_file, model_name, providers

KEY, GEMINI_KEY = "cle-factice", "autre-cle-factice"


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
        for name in ("GEMINI_API_KEY", "CYBERSEC_PROVIDERS", "CYBERSEC_GEMINI_MODEL", "CYBERSEC_MODEL", "CYBERSEC_API_URL", "MAINTIDOC_MODEL"):
            os.environ.pop(name, None)
        for target, name, value in ((model.httpx, "post", post), (model.time, "sleep", self.sleep)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.slept = []
        model.COOLDOWN.clear()
        self.addCleanup(model.COOLDOWN.clear)

    def sleep(self, seconds):
        self.slept.append(round(seconds, 1))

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

    def both(self, order=""):
        context = patch.dict(os.environ, {"GEMINI_API_KEY": GEMINI_KEY, "CYBERSEC_PROVIDERS": order})
        context.start()
        self.addCleanup(context.stop)

    def hosts(self):
        return ["gemini" if "googleapis" in r["url"] else "groq" for r in self.requests]

    def test_a_reached_quota_switches_at_once_and_is_remembered(self):
        self.both()
        self.responses = [reply({}, 429, **{"retry-after": "958"}), reply('{"incident": true}'), reply('{"incident": false}'), reply('{"incident": true}')]
        checks = []
        api = model.ApiModel(check_session=lambda: checks.append(1))
        self.assertTrue(api.intent("x").incident)
        self.assertFalse(api.intent("x").incident)
        self.assertTrue(model.ApiModel().intent("x").incident)  # Demande suivante : Groq n’est pas rappelé pour rien.
        self.assertEqual((self.hosts(), self.slept, len(checks)), (["groq", "gemini", "gemini", "gemini"], [], 3))
        self.assertEqual(api.versions["model"], DEFAULT_GEMINI_MODEL)
        model.COOLDOWN.update({p: 0.0 for p in model.COOLDOWN})  # Le délai est passé : retour au service préféré.
        self.responses = [reply('{"incident": true}')]
        api.intent("x")
        self.assertEqual((self.hosts()[-1], api.versions["model"]), ("groq", f"{DEFAULT_GEMINI_MODEL} + {DEFAULT_MODEL}"))

    def test_each_service_gets_only_its_own_key_model_and_options(self):
        self.both()
        self.responses = [reply({}, 429, **{"retry-after": "60"}), reply('{"incident": true}')]
        model.ApiModel().intent("mot de passe : Azerty!99")
        groq, gemini = self.requests
        self.assertEqual((groq["headers"]["Authorization"], gemini["headers"]["Authorization"]), (f"Bearer {KEY}", f"Bearer {GEMINI_KEY}"))
        self.assertEqual((gemini["json"]["model"], "reasoning_effort" in gemini["json"]), (DEFAULT_GEMINI_MODEL, False))
        self.assertGreater(gemini["json"]["max_completion_tokens"], groq["json"]["max_completion_tokens"])
        self.assertEqual(gemini["json"]["messages"], groq["json"]["messages"])
        self.assertNotIn("Azerty", self.sent())
        self.assertNotIn(KEY, repr(providers()))

    def test_a_brief_outage_is_retried_soon_when_the_other_service_is_at_its_limit(self):
        self.both()
        self.responses = [reply({}, 429, **{"retry-after": "607"}), reply({}, 503), reply('{"incident": true}')]
        model.ApiModel().intent("x")
        self.assertEqual((self.hosts(), self.slept), (["groq", "gemini", "gemini"], [4.0]))

    def test_a_short_wait_keeps_the_preferred_service(self):
        self.both()
        self.responses = [reply({}, 429, **{"retry-after": "2"}), reply('{"incident": true}')]
        model.ApiModel().intent("x")
        self.assertEqual((self.hosts(), self.slept), (["groq", "groq"], [2.0]))

    def test_outage_refusal_and_oversized_request_also_switch(self):
        self.both()
        for failure in (httpx.ConnectError("coupure"), httpx.ReadTimeout("lent"), reply({}, 503), reply({}, 401), reply({}, 404), reply({}, 413)):
            model.COOLDOWN.clear()
            self.requests.clear()
            self.responses = [failure, reply('{"incident": true}')]
            with self.subTest(failure=str(failure)):
                self.assertTrue(model.ApiModel().intent("x").incident)
                self.assertEqual((self.hosts(), self.slept), (["groq", "gemini"], []))

    def test_order_can_put_gemini_first_and_read_its_errors(self):
        self.both("gemini, groq")
        quota = httpx.Response(429, json=[{"error": {"code": 429, "details": [{"@type": "x"}, {"retryDelay": "41.5s"}]}}])
        self.responses = [quota, reply('{"incident": true}')]
        model.ApiModel().intent("x")
        self.assertEqual(self.hosts(), ["gemini", "groq"])
        self.assertEqual(model._quota_wait(quota, 1.0), 41.5)
        with patch.dict(os.environ, {"CYBERSEC_PROVIDERS": "gemini"}):
            model.COOLDOWN.clear()
            self.responses = [httpx.Response(400, json=[{"error": {"code": 400, "message": "Please pass a valid API key"}}])]
            with self.assertRaisesRegex(RuntimeError, "GEMINI_API_KEY"):
                model.ApiModel().intent("x")

    def test_when_both_quotas_are_reached_the_shortest_wait_is_used_or_explained(self):
        self.both()
        self.responses = [reply({}, 429, **{"retry-after": "40"}), reply({}, 429, **{"retry-after": "20"}), reply('{"incident": true}')]
        model.ApiModel().intent("x")
        self.assertEqual((self.hosts(), self.slept), (["groq", "gemini", "gemini"], [20.0]))
        model.COOLDOWN.clear()
        self.responses = [reply({}, 429, **{"retry-after": "3600"}), reply({}, 429, **{"retry-after": "3600"})]
        with self.assertRaisesRegex(RuntimeError, "quota"):
            model.ApiModel().intent("x")

    def test_providers_follow_the_keys_and_the_notice_names_them(self):
        self.assertEqual((destinations(), data_warning()), ("Groq", ""))
        self.both()
        self.assertEqual([p.name for p in providers()], ["groq", "gemini"])
        self.assertIn("Groq ou Google", destinations())
        self.assertIn("relire", data_warning())
        with patch.dict(os.environ, {"CYBERSEC_PROVIDERS": "groq"}):  # Clé présente, mais service écarté : rien ne lui est envoyé.
            self.assertEqual(([p.name for p in providers()], data_warning()), (["groq"], ""))
        with patch.dict(os.environ, {"CYBERSEC_PROVIDERS": "groq,autre"}), self.assertRaisesRegex(ValueError, "autre"):
            providers()

    def test_english_questions_are_answered_in_english(self):
        for text in ("I'm a sysadmin. One of our user accounts is compromised, what steps should I take?", "Is this email safe?", "What do I do?",
                     "Refund?", "List open tickets", "Supplier changed bank details", "Which MFA type resists phishing best?"):
            self.assertTrue(model.in_english(text), text)
        for text in ("Je suis administrateur : un compte utilisateur est compromis, quelles mesures prendre ?", "Que faire ?", "CVE-2024-3400", "", "Quels sont les tickets ouverts ?", "Impôts ?",
                     "Est-ce que le mail « your account is locked » est normal, et que dois-je faire ?"):
            self.assertFalse(model.in_english(text), text)
        state = {"question": "What do I do?", "search": {"evidence": [{"id": "g/1", "type": "texte", "text": "x"}], "images": []}}
        content = json.dumps({"status": "answered", "answer": ["Reset it."], "citations": ["g/1"], "uncertainties": []})
        self.responses = [reply(content), reply(content)]
        model.ApiModel().answer(state)
        model.ApiModel().answer({**state, "question": "Que faire ?"})
        self.assertEqual(["LANGUAGE: the question is in English." in json.dumps(r["json"]) for r in self.requests], [True, False])
        self.assertTrue(model.wrong_language("Is this safe?", "Ce message présente des indices suspects."))
        self.assertFalse(model.wrong_language("Is this safe?", "This message shows suspicious signs."))
        self.assertFalse(model.wrong_language("Est-ce sûr ?", "Ce message présente des indices suspects."))

    def test_long_side_texts_are_cut_instead_of_refused(self):
        self.responses = [reply(json.dumps({"visible_text": "a" * 5000, "summary": "b" * 900}))]
        seen = model.ApiModel(png()).observe()
        self.assertEqual((len(seen.visible_text), len(seen.summary)), (2000, 400))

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
