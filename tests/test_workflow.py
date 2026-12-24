import io
import os
import unittest
from json import dumps
from unittest.mock import patch

import httpx
from PIL import Image
from langgraph.types import Command

from cybersecassist.agent import model as model_module
from cybersecassist.agent.graph import REASSURANCE, build_graph, table_definition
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


class ScriptedApi:
    """API simulée : répond selon le schéma demandé et garde chaque requête."""

    def __init__(self):
        self.requests, self.answers, self.verdicts = [], [], []

    def __call__(self, url, json=None, headers=None, timeout=None):
        self.requests.append(json)
        fields = fields_of(json)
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
        text = content if isinstance(content, str) else dumps(content)
        return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})


def fields_of(request):
    return request["response_format"]["json_schema"]["schema"]["properties"]


def answered(*citations):
    return {"status": "answered", "answer": ["1. Isoler.", "2. Signaler."], "citations": list(citations), "uncertainties": []}


class CybersecWorkflowTests(unittest.TestCase):
    """Domaine cybersécurité : capture, figures et second essai, avec le vrai ApiModel."""

    def setUp(self):
        self.calls = []
        self.api = ScriptedApi()
        for context in (patch.dict(os.environ, {"CYBERSEC_DOMAIN": str(DEFAULT_DOMAIN_FILE), "GROQ_API_KEY": "cle-factice"}),
                        patch.object(model_module.httpx, "post", self.api),
                        patch.object(model_module.time, "sleep")):
            context.start()
            self.addCleanup(context.stop)

    def search(self, question, attempt, **options):
        self.calls.append((question, options))
        passages = [{"id": f"g/t{n}", "type": "texte", "text": f"Passage {n}"} for n in (1, 2)]
        return {"evidence": [p for p in passages if p["id"] not in options.get("exclude", ())],
                "images": [{"id": "g/fig", "type": "image", "text": "Figure 1", "page": 4, "bytes": png("red")}]}

    def ask(self, question="Est-ce du phishing ?", photo=None):
        local = model_module.ApiModel(photo)
        return build_graph(self.search, local, None).invoke(
            {"question": question, "has_photo": bool(photo)}, {"configurable": {"thread_id": "t"}})

    def test_screenshot_content_guides_the_search_within_the_call_budget(self):
        self.api.answers = [answered("g/t1"), answered("g/t2")]
        self.api.verdicts = [{"supported": False, "supporting_citations": [], "reason": "Non."},
                                   {"supported": True, "supporting_citations": ["g/t2"], "reason": "Oui."}]
        state = self.ask(photo=png())
        self.assertIn("payroll credentials", self.calls[0][0])
        self.assertIn("paie@faux.test", self.calls[0][0])
        self.assertTrue(state["supported"])
        self.assertEqual(len(self.api.requests), 6)  # Plafond du sujet, second essai compris.

    def test_without_screenshot_the_question_is_searched_alone(self):
        self.api.answers = [answered("g/t1")]
        self.api.verdicts = [{"supported": True, "supporting_citations": ["g/t1"], "reason": "Oui."}]
        state = self.ask()
        self.assertEqual(self.calls, [("Est-ce du phishing ?", {})])
        self.assertEqual(state["answer"]["answer"], "1. Isoler.\n2. Signaler.")

    def test_a_figure_can_be_cited_and_is_shown_to_the_verifier(self):
        self.api.answers = [answered("g/fig")]
        self.api.verdicts = [{"supported": True, "supporting_citations": ["g/fig"], "reason": "Visible."}]
        state = self.ask("Que montre la figure ?")
        self.assertEqual((state["supported"], state["answer"]["citations"]), (True, ["g/fig"]))
        self.assertEqual(sum(p["type"] == "image_url" for p in self.api.requests[-1]["messages"][-1]["content"]), 1)

    def test_an_answer_in_the_wrong_language_is_rewritten_once(self):
        french = {**answered("g/t1"), "answer": ["Changez le mot de passe et prévenez l’équipe."]}
        self.api.answers = [french, {**answered("g/t1"), "answer": ["Change the password and tell the team."]}]
        self.api.verdicts = [{"supported": True, "supporting_citations": ["g/t1"], "reason": "Oui."}]
        state = self.ask("What should I do?")
        self.assertEqual((state["attempt"], state["supported"], state["answer"]["answer"]), (2, True, "Change the password and tell the team."))
        self.assertEqual(self.calls[1][1], {})
        self.api.answers = [french, french]  # Encore en français : la réponse vérifiée est gardée.
        self.api.verdicts = [{"supported": True, "supporting_citations": ["g/t1"], "reason": "Oui."}]
        self.assertTrue(self.ask("What should I do?")["supported"])

    def test_a_refusal_in_the_wrong_language_is_rewritten_and_the_fallback_follows_the_question(self):
        refusal = {"status": "needs_clarification", "answer": ["Cette question ne concerne pas la cybersécurité."], "citations": [], "uncertainties": []}
        self.api.answers = [refusal, {**refusal, "answer": ["This is not about cybersecurity."]}]
        self.assertEqual(self.ask("Who will win the next World Cup?")["answer"]["answer"], "This is not about cybersecurity.")
        self.api.answers = ['{"status": "answ', '{"status": "answ']
        self.assertTrue(self.ask("What should I do?")["answer"]["answer"].startswith("Could you"))

    def test_retry_replaces_rejected_passages_but_keeps_the_best_one(self):
        self.api.answers = [answered("g/t1", "g/t2"), answered("g/t1")]
        self.api.verdicts = [{"supported": False, "supporting_citations": [], "reason": "Hors sujet."},
                                   {"supported": True, "supporting_citations": ["g/t1"], "reason": "Oui."}]
        state = self.ask()
        self.assertEqual(self.calls[1][1], {"exclude": ["g/t2"]})
        first, second = [r["messages"][-1]["content"][0]["text"] for r in self.api.requests if "status" in fields_of(r)]
        self.assertNotIn("Hors sujet.", first)
        self.assertIn("Hors sujet.", second)
        self.assertTrue(state["supported"])

    def test_a_screenshot_can_be_cited_as_an_observation(self):
        self.api.answers = [answered("CAPTURE", "g/t1")]
        self.api.verdicts = [{"supported": True, "supporting_citations": ["CAPTURE", "g/t1"], "reason": "Oui."}]
        state = self.ask(photo=png())
        self.assertEqual((state["supported"], state["answer"]["citations"]), (True, ["CAPTURE", "g/t1"]))
        self.assertEqual((state["capture"]["type"], "faux.test" in state["capture"]["text"]), ("observation", True))
        for request in self.api.requests[-2:]:  # Rédaction et vérification : la capture est transmise, l’adresse est masquée.
            sent = request["messages"][-1]["content"][0]["text"]
            self.assertIn("CAPTURE", sent)
            self.assertNotIn("paie@", sent)

    def test_a_reassuring_answer_about_a_screenshot_is_refused_without_asking_the_model(self):
        self.api.answers = [{**answered("CAPTURE"), "answer": ["Ce message est sûr."]}] * 2
        state = self.ask(photo=png())
        self.assertEqual((state["attempt"], state["supported"], state["answer"]["status"]), (2, False, "needs_clarification"))
        self.assertEqual(state["reason"], REASSURANCE)
        self.assertNotIn("sûr", state["answer"]["answer"])

    def test_invalid_output_gets_a_second_attempt(self):
        self.api.answers = ['{"status": "answ', answered("g/t1")]
        self.api.verdicts = [{"supported": True, "supporting_citations": ["g/t1"], "reason": "Oui."}]
        self.assertTrue(self.ask()["supported"])
        self.api.answers = ['{"status": "answ', '{"status": "answ']
        state = self.ask()
        self.assertEqual((state["attempt"], state["answer"]["status"]), (2, "needs_clarification"))

    def test_timeout_in_the_second_attempt_ends_with_a_clarification(self):
        self.api.answers = [answered("g/t1"), *[httpx.ReadTimeout("lent")] * 3]
        self.api.verdicts = [{"supported": False, "supporting_citations": [], "reason": "Non."}]
        state = self.ask()
        self.assertEqual(state["answer"]["status"], "needs_clarification")
        self.assertIn("Temps de calcul", state["answer"]["uncertainties"][0])
        self.api.answers = [httpx.ReadTimeout("lent")] * 3
        with self.assertRaises(TimeoutError):
            self.ask()

    def test_versions_record_the_reranker(self):
        with patch.dict(os.environ, {"CYBERSEC_RERANKER": "/models/reranker-x"}):
            self.assertEqual(model_module.ApiModel().versions["reranker"], "reranker-x")


if __name__ == "__main__":
    unittest.main()
