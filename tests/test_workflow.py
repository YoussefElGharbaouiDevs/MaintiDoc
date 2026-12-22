import io
import json
import os
import unittest
from unittest.mock import patch

import httpx
from PIL import Image
from langgraph.types import Command

from cybersecassist.agent import model as model_module
from cybersecassist.agent.graph import build_graph, table_definition
from cybersecassist.agent.schemas import Verdict
from cybersecassist.settings import DEFAULT_DOMAIN_FILE
from tests.fixtures import FixtureModels, SanCase, fixture_graph


class WorkflowTests(SanCase):
    def test_definition_fallback_requires_one_exact_row(self):
        row = {"type": "tableau", "text": "Code: AB-13 | État: arrêté", "id": "row"}
        question = "Que signifie le code AB-13 sur le SAN-LAB 2000 ?"
        self.assertEqual(table_definition(question, [row], "SAN-LAB 2000")["answer"], row["text"])
        self.assertIsNone(table_definition(question, [row], "Autre baie"))
        self.assertIsNone(table_definition(question, [row, row], "SAN-LAB 2000"))
        self.assertIsNone(table_definition("Qui a traité AB-13 ?", [row]))

    def test_invented_citation_blocks_ticket(self):
        model = FixtureModels()
        model.answer = lambda s: {"status": "answered", "answer": "Cause confirmée.",
                                  "citations": ["source-inconnue"], "uncertainties": []}
        state = fixture_graph(model, lambda name, args: {}).invoke(
            {"question": "ticket"}, {"configurable": {"thread_id": "invalid"}})
        self.assertEqual(state["attempt"], 2)
        self.assertEqual(state["answer"]["status"], "needs_clarification")
        self.assertNotIn("draft", state)

    def test_graph_can_cancel_and_withhold_unsupported_answers(self):
        model = FixtureModels()
        graph = fixture_graph(model, lambda name, args: {})
        config = {"configurable": {"thread_id": "cancel"}}
        graph.invoke({"question": "AL-01"}, config)
        state = graph.invoke(Command(resume=False), config)
        self.assertEqual(state["ticket"]["status"], "cancelled")
        model.verify = lambda state: Verdict(supported=False, supporting_citations=[], reason="preuve insuffisante")
        state = graph.invoke({"question": "AL-02"}, {"configurable": {"thread_id": "unsupported"}})
        self.assertEqual(state["attempt"], 2)
        self.assertEqual(state["answer"]["status"], "needs_clarification")
        self.assertNotIn("draft", state)


def png(color="white"):
    buffer = io.BytesIO()
    Image.new("RGB", (200, 200), color).save(buffer, "PNG")
    return buffer.getvalue()


class ScriptedClient:
    """Ollama simulé : répond selon le schéma demandé et garde chaque requête."""
    requests, answers, verdicts = [], [], []

    def __init__(self, **options):
        pass

    def show(self, name):
        return type("Shown", (), {"capabilities": ["vision"]})()

    def chat(self, **request):
        self.requests.append(request)
        fields = request["format"]["properties"]
        if "visible_text" in fields:
            content = {"visible_text": "De : paie@faux.test", "summary": "Email asking to confirm payroll credentials."}
        elif "incident" in fields:
            content = {"incident": False}
        elif "supported" in fields:
            content = self.verdicts.pop(0)
        else:
            content = self.answers.pop(0)
        if isinstance(content, Exception):
            raise content
        text = content if isinstance(content, str) else json.dumps(content)
        return type("Reply", (), {"message": type("Message", (), {"content": text})()})()


def answered(*citations):
    return {"status": "answered", "answer": "Réponse.", "citations": list(citations), "uncertainties": []}


class CybersecWorkflowTests(unittest.TestCase):
    """Domaine cybersécurité : capture, figures et second essai, avec le vrai LocalModel."""

    def setUp(self):
        self.calls = []
        ScriptedClient.requests, ScriptedClient.answers, ScriptedClient.verdicts = [], [], []
        for context in (patch.dict(os.environ, {"CYBERSEC_DOMAIN": str(DEFAULT_DOMAIN_FILE)}),
                        patch.object(model_module, "Client", ScriptedClient)):
            context.start()
            self.addCleanup(context.stop)

    def search(self, question, attempt, **options):
        self.calls.append((question, options))
        passages = [{"id": f"g/t{n}", "type": "texte", "text": f"Passage {n}"} for n in (1, 2)]
        return {"evidence": [p for p in passages if p["id"] not in options.get("exclude", ())],
                "images": [{"id": "g/fig", "type": "image", "text": "Figure 1", "page": 4, "bytes": png("red")}]}

    def ask(self, question="Est-ce du phishing ?", photo=None):
        local = model_module.LocalModel("m", 8192, photo)
        return build_graph(self.search, local, None).invoke(
            {"question": question, "has_photo": bool(photo)}, {"configurable": {"thread_id": "t"}})

    def test_screenshot_content_guides_the_search_within_the_call_budget(self):
        ScriptedClient.answers = [answered("g/t1"), answered("g/t2")]
        ScriptedClient.verdicts = [{"supported": False, "supporting_citations": [], "reason": "Non."},
                                   {"supported": True, "supporting_citations": ["g/t2"], "reason": "Oui."}]
        state = self.ask(photo=png())
        self.assertIn("payroll credentials", self.calls[0][0])
        self.assertIn("paie@faux.test", self.calls[0][0])
        self.assertTrue(state["supported"])
        self.assertEqual(len(ScriptedClient.requests), 6)  # Plafond du sujet, second essai compris.

    def test_without_screenshot_the_question_is_searched_alone(self):
        ScriptedClient.answers = [answered("g/t1")]
        ScriptedClient.verdicts = [{"supported": True, "supporting_citations": ["g/t1"], "reason": "Oui."}]
        self.ask()
        self.assertEqual(self.calls, [("Est-ce du phishing ?", {})])

    def test_a_figure_can_be_cited_and_is_shown_to_the_verifier(self):
        ScriptedClient.answers = [answered("g/fig")]
        ScriptedClient.verdicts = [{"supported": True, "supporting_citations": ["g/fig"], "reason": "Visible."}]
        state = self.ask("Que montre la figure ?")
        self.assertEqual((state["supported"], state["answer"]["citations"]), (True, ["g/fig"]))
        self.assertEqual(len(ScriptedClient.requests[-1]["messages"][-1]["images"]), 1)

    def test_retry_replaces_rejected_passages_and_states_the_reason(self):
        ScriptedClient.answers = [answered("g/t1"), answered("g/t2")]
        ScriptedClient.verdicts = [{"supported": False, "supporting_citations": [], "reason": "Hors sujet."},
                                   {"supported": True, "supporting_citations": ["g/t2"], "reason": "Oui."}]
        state = self.ask()
        self.assertEqual(self.calls[1][1], {"exclude": ["g/t1"]})
        first, second = [r["messages"][-1]["content"] for r in ScriptedClient.requests if "status" in r["format"]["properties"]]
        self.assertNotIn("Hors sujet.", first)
        self.assertIn("Hors sujet.", second)
        self.assertTrue(state["supported"])

    def test_invalid_output_gets_a_second_attempt(self):
        ScriptedClient.answers = ['{"status": "answ', answered("g/t1")]
        ScriptedClient.verdicts = [{"supported": True, "supporting_citations": ["g/t1"], "reason": "Oui."}]
        self.assertTrue(self.ask()["supported"])
        ScriptedClient.answers = ['{"status": "answ', '{"status": "answ']
        state = self.ask()
        self.assertEqual((state["attempt"], state["answer"]["status"]), (2, "needs_clarification"))

    def test_timeout_in_the_second_attempt_ends_with_a_clarification(self):
        ScriptedClient.answers = [answered("g/t1"), httpx.ReadTimeout("lent")]
        ScriptedClient.verdicts = [{"supported": False, "supporting_citations": [], "reason": "Non."}]
        state = self.ask()
        self.assertEqual(state["answer"]["status"], "needs_clarification")
        self.assertIn("Temps de calcul", state["answer"]["uncertainties"][0])
        ScriptedClient.answers = [httpx.ReadTimeout("lent")]
        with self.assertRaises(TimeoutError):
            self.ask()

    def test_versions_record_the_reranker(self):
        with patch.dict(os.environ, {"CYBERSEC_RERANKER": "/models/reranker-x"}):
            self.assertEqual(model_module.LocalModel("m", 8192).versions["reranker"], "reranker-x")


if __name__ == "__main__":
    unittest.main()
