import os
import unittest
from unittest.mock import patch

from cybersecassist.agent import model
from cybersecassist.settings import DEFAULT_MODEL, DEFAULT_OLLAMA_HOST, model_name, ollama_host


class FakeClient:
    hosts = []

    def __init__(self, host, timeout=None):
        self.hosts.append(host)

    def show(self, name):
        capabilities = ["completion", "vision", "thinking"] if name.startswith("qwen3.5") else ["completion", "vision"]
        return type("Shown", (), {"capabilities": capabilities})()

    def chat(self, **kwargs):
        return kwargs


class ModelTests(unittest.TestCase):
    def setUp(self):
        model._THINKING.clear()
        FakeClient.hosts.clear()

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


if __name__ == "__main__":
    unittest.main()
