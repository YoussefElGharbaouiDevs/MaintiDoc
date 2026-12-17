import unittest

from langgraph.types import Command

from cybersecassist.agent.graph import table_definition
from cybersecassist.agent.schemas import Verdict
from tests.fixtures import FixtureModels, fixture_graph


class WorkflowTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
