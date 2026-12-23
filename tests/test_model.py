import io
import json
import os
import unittest
from unittest.mock import patch

import httpx
from PIL import Image

from cybersecassist.agent import model
from cybersecassist.settings import (
    DEFAULT_GEMINI_MODEL,
    DEFAULT_GROQ_MODEL,
    DEFAULT_MODEL,
    DEFAULT_OLLAMA_HOST,
    active_model_label,
    llm_provider,
    model_name,
    ollama_host,
)


def _png_bytes():
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), "red").save(buf, "PNG")
    return buf.getvalue()


class FakeClient:
    hosts = []

    def __init__(self, host, timeout=None):
        self.hosts.append(host)

    def show(self, name):
        capabilities = ["completion", "vision", "thinking"] if name.startswith("qwen3.5") else ["completion", "vision"]
        return type("Shown", (), {"capabilities": capabilities})()

    def chat(self, **kwargs):
        return kwargs


class FakeHttpResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload
        self.text = payload if isinstance(payload, str) else json.dumps(payload)

    def json(self):
        return self._payload


class ScriptedHttpClient:
    responses = []
    requests = []

    def __init__(self, timeout=None):
        self.timeout = timeout

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def post(self, url, json=None, headers=None):
        self.requests.append({"url": url, "json": json, "headers": headers or {}})
        return self.responses.pop(0)


class ModelTests(unittest.TestCase):
    def setUp(self):
        model._THINKING.clear()
        FakeClient.hosts.clear()
        ScriptedHttpClient.responses = []
        ScriptedHttpClient.requests = []

    def call(self, name):
        local = model.LocalModel(name, 4096)
        return local.chat(model=name, messages=[])

    @patch.object(model, "Client", FakeClient)
    def test_thinking_is_disabled_only_for_models_that_support_it(self):
        self.assertIs(self.call("qwen3.5:4b")["think"], False)
        self.assertNotIn("think", self.call("qwen2.5vl:3b"))

    @patch.object(model, "Client", FakeClient)
    def test_ollama_host_and_model_come_from_settings(self):
        with patch.dict(os.environ, {"CYBERSEC_OLLAMA_HOST": "http://gpu-box:11434", "CYBERSEC_MODEL": "qwen3.5:9b"}):
            self.assertEqual((ollama_host(), model_name()), ("http://gpu-box:11434", "qwen3.5:9b"))
            self.call("qwen3.5:9b")
        self.assertEqual(FakeClient.hosts[-1], "http://gpu-box:11434")
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual((ollama_host(), model_name()), (DEFAULT_OLLAMA_HOST, DEFAULT_MODEL))

    def test_provider_selection_and_model_class(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(llm_provider(), "ollama")
            self.assertIs(model.model_class(), model.LocalModel)
        with patch.dict(os.environ, {"GEMINI_API_KEY": "g-key"}, clear=True):
            self.assertEqual(llm_provider(), "gemini")
            self.assertEqual(active_model_label(), f"{DEFAULT_GEMINI_MODEL} (repli : {DEFAULT_MODEL})")
            self.assertIs(model.model_class(), model.ApiModel)
        with patch.dict(os.environ, {"GEMINI_API_KEY": "g-key", "GROQ_API_KEY": "q-key"}, clear=True):
            self.assertEqual(llm_provider(), "gemini")
            self.assertEqual(active_model_label(), f"{DEFAULT_GEMINI_MODEL} (repli : {DEFAULT_GROQ_MODEL}, {DEFAULT_MODEL})")
        with patch.dict(os.environ, {"GROQ_API_KEY": "q-key"}, clear=True):
            self.assertEqual(llm_provider(), "groq")
            self.assertEqual(active_model_label(), f"{DEFAULT_GROQ_MODEL} (repli : {DEFAULT_MODEL})")
            self.assertIs(model.model_class(), model.ApiModel)
        with patch.dict(os.environ, {"GEMINI_API_KEY": "g-key", "CYBERSEC_LLM_PROVIDER": "ollama"}, clear=True):
            self.assertEqual(llm_provider(), "ollama")
            self.assertIs(model.model_class(), model.LocalModel)

    @patch.object(model.httpx, "Client", ScriptedHttpClient)
    def test_api_model_calls_gemini_with_header_and_inline_image(self):
        ScriptedHttpClient.responses = [
            FakeHttpResponse(200, {"candidates": [{"content": {"parts": [{"text": '{"incident": true}'}]}}]})
        ]
        api = model.ApiModel(DEFAULT_GEMINI_MODEL, 8192, provider="gemini", gemini_key="secret-gem", groq_key="secret-groq")
        result = api.chat(
            format={"type": "object", "properties": {"incident": {"type": "boolean"}}},
            messages=[
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "hi", "images": [_png_bytes()]},
            ],
            options={"temperature": 0, "num_predict": 30},
        )
        self.assertEqual(result.message.content, '{"incident": true}')
        req = ScriptedHttpClient.requests[0]
        self.assertNotIn("secret-gem", req["url"])
        self.assertEqual(req["headers"]["x-goog-api-key"], "secret-gem")
        self.assertIn("responseJsonSchema", req["json"]["generationConfig"])
        self.assertGreaterEqual(req["json"]["generationConfig"]["maxOutputTokens"], 1024)
        self.assertIn("inlineData", req["json"]["contents"][0]["parts"][1])
        self.assertEqual(req["json"]["generationConfig"]["thinkingConfig"], {"thinkingLevel": "minimal"})

    @patch.object(model.httpx, "Client", ScriptedHttpClient)
    def test_gemini_rate_limit_falls_back_to_groq_and_sticks_for_request(self):
        ScriptedHttpClient.responses = [
            FakeHttpResponse(429, {"error": {"status": "RESOURCE_EXHAUSTED"}}),
            FakeHttpResponse(200, {"choices": [{"message": {"content": '<think>ok</think>{"incident": true}'}}]}),
            FakeHttpResponse(200, {"choices": [{"message": {"content": '{"incident": false}'}}]}),
        ]
        api = model.ApiModel(DEFAULT_GEMINI_MODEL, 8192, provider="gemini", gemini_key="g-key", groq_key="q-key")
        first = api.chat(
            format={"type": "object"},
            messages=[{"role": "user", "content": "check", "images": [_png_bytes()]}],
            options={"temperature": 0, "num_predict": 50},
        )
        second = api.chat(
            format={"type": "object"},
            messages=[{"role": "user", "content": "again"}],
            options={"temperature": 0, "num_predict": 50},
        )
        self.assertEqual(first.message.content, '{"incident": true}')
        self.assertEqual(second.message.content, '{"incident": false}')
        self.assertTrue(api.fallback_used)
        self.assertEqual(api.versions["provider"], "gemini->groq")
        self.assertEqual(api.versions["model"], f"{DEFAULT_GEMINI_MODEL} -> {DEFAULT_GROQ_MODEL}")
        self.assertEqual(len(ScriptedHttpClient.requests), 3)
        self.assertIn("generativelanguage.googleapis.com", ScriptedHttpClient.requests[0]["url"])
        self.assertIn("api.groq.com", ScriptedHttpClient.requests[1]["url"])
        self.assertIn("api.groq.com", ScriptedHttpClient.requests[2]["url"])
        self.assertEqual(ScriptedHttpClient.requests[1]["headers"]["Authorization"], "Bearer q-key")
        self.assertEqual(ScriptedHttpClient.requests[1]["json"]["messages"][0]["content"][1]["type"], "image_url")

    @patch.object(model, "Client", FakeClient)
    @patch.object(model.httpx, "Client", ScriptedHttpClient)
    def test_both_apis_limited_falls_back_to_local_ollama_and_sticks(self):
        ScriptedHttpClient.responses = [
            FakeHttpResponse(403, {"error": {"message": "Quota exceeded for quota metric"}}),
            FakeHttpResponse(429, {"error": {"message": "Rate limit reached"}}),
        ]
        api = model.ApiModel(
            DEFAULT_GEMINI_MODEL, 8192,
            provider="gemini", gemini_key="g-secret", groq_key="q-secret", local_model_id="qwen3.5:4b",
        )
        first = api.chat(messages=[{"role": "user", "content": "first"}])
        second = api.chat(messages=[{"role": "user", "content": "second"}])
        self.assertEqual(first["model"], "qwen3.5:4b")
        self.assertIs(first["think"], False)
        self.assertEqual(second["model"], "qwen3.5:4b")
        self.assertTrue(api.fallback_used)
        self.assertTrue(api.local_fallback_used)
        self.assertEqual(api.versions["provider"], "gemini->groq->ollama")
        self.assertEqual(api.versions["model"], f"{DEFAULT_GEMINI_MODEL} -> {DEFAULT_GROQ_MODEL} -> qwen3.5:4b")
        self.assertEqual(api.calls, 2)  # Shared call budget, no double counting.
        self.assertEqual(len(ScriptedHttpClient.requests), 2)  # Second call went straight to Ollama.

    @patch.object(model, "Client", FakeClient)
    @patch.object(model.httpx, "Client", ScriptedHttpClient)
    def test_gemini_errors_and_missing_groq_fall_back_to_local_without_leaking_keys(self):
        api_no_groq = model.ApiModel(
            DEFAULT_GEMINI_MODEL, 8192,
            provider="gemini", gemini_key="g-secret", groq_key="", local_model_id="qwen3.5:4b",
        )
        ScriptedHttpClient.responses = [FakeHttpResponse(429, "quota exceeded")]
        result = api_no_groq.chat(messages=[{"role": "user", "content": "x"}])
        self.assertEqual(result["model"], "qwen3.5:4b")
        self.assertEqual(api_no_groq.versions["provider"], "gemini->ollama")
        self.assertTrue(api_no_groq.local_fallback_used)

        api_bad_key = model.ApiModel(DEFAULT_GEMINI_MODEL, 8192, provider="gemini", gemini_key="g-secret", groq_key="q-secret")
        ScriptedHttpClient.responses = [FakeHttpResponse(401, "invalid key")]
        with self.assertRaises(RuntimeError) as ctx:
            api_bad_key.chat(messages=[{"role": "user", "content": "x"}])
        self.assertIn("GEMINI_API_KEY", str(ctx.exception))
        self.assertNotIn("g-secret", str(ctx.exception))
        self.assertEqual(len(ScriptedHttpClient.requests), 2)  # No fallback on invalid key.

        class DownOllama:
            def __init__(self, host, timeout=None):
                pass

            def show(self, name):
                raise ConnectionError("Ollama down")

            def chat(self, **kwargs):
                raise ConnectionError("Ollama down")

        with patch.object(model, "Client", DownOllama):
            api_all_down = model.ApiModel(DEFAULT_GEMINI_MODEL, 8192, provider="gemini", gemini_key="g-secret", groq_key="q-secret")
            ScriptedHttpClient.responses = [
                FakeHttpResponse(429, "quota"),
                FakeHttpResponse(429, "rate limit"),
            ]
            with self.assertRaises(RuntimeError) as ctx:
                api_all_down.chat(messages=[{"role": "user", "content": "x"}])
            self.assertIn("Ollama", str(ctx.exception))
            self.assertNotIn("g-secret", str(ctx.exception))
            self.assertNotIn("q-secret", str(ctx.exception))

    @patch.object(model, "Client", FakeClient)
    @patch.object(model.httpx, "Client", ScriptedHttpClient)
    def test_empty_gemini_response_falls_back_to_groq_then_local(self):
        ScriptedHttpClient.responses = [
            FakeHttpResponse(200, {"candidates": [{"finishReason": "SAFETY", "content": {"parts": []}}]}),
            FakeHttpResponse(200, {"choices": [{"message": {"content": '{"incident": true}'}}]}),
            FakeHttpResponse(200, {"candidates": []}),
            FakeHttpResponse(200, {"choices": [{"message": {"content": ""}}]}),
        ]
        api = model.ApiModel(
            DEFAULT_GEMINI_MODEL, 8192,
            provider="gemini", gemini_key="g-key", groq_key="q-key", local_model_id="qwen3.5:4b",
        )
        first = api.chat(messages=[{"role": "user", "content": "photo", "images": [_png_bytes()]}])
        self.assertEqual(first.message.content, '{"incident": true}')
        self.assertEqual(api.versions["provider"], "gemini->groq")
        second = api.chat(messages=[{"role": "user", "content": "photo2", "images": [_png_bytes()]}])
        self.assertEqual(second["model"], "qwen3.5:4b")
        self.assertEqual(api.versions["provider"], "gemini->groq->ollama")
        self.assertTrue(api.local_fallback_used)

    @patch.object(model.httpx, "Client", ScriptedHttpClient)
    def test_timeout_falls_back_and_raises_when_budget_expired(self):
        class TimeoutClient(ScriptedHttpClient):
            def post(self, url, json=None, headers=None):
                raise httpx.ReadTimeout("slow")

        class TimeoutOllama:
            def __init__(self, host, timeout=None):
                pass

            def show(self, name):
                raise httpx.ReadTimeout("slow")

            def chat(self, **kwargs):
                raise httpx.ReadTimeout("slow")

        with patch.object(model.httpx, "Client", TimeoutClient), patch.object(model, "Client", TimeoutOllama):
            api = model.ApiModel(DEFAULT_GEMINI_MODEL, 8192, provider="gemini", gemini_key="g-key", groq_key="q-key")
            with self.assertRaises(TimeoutError):
                api.chat(messages=[{"role": "user", "content": "x"}])
            self.assertEqual(api.versions["provider"], "gemini->groq->ollama")


if __name__ == "__main__":
    unittest.main()
