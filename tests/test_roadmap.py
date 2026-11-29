import io
import tempfile
import hashlib
import unittest
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

import numpy as np
from langgraph.types import Command
from PIL import Image

from maintidoc import maintenance as service
from maintidoc.maintenance_client import call_tool
from maintidoc.security import login_user, set_account
from maintidoc.manuals import list_manuals, read_manual, save_manual
from maintidoc.retrieval import SearchIndex, revision_key, select_evidence, version_filter
from maintidoc.workflow import Plan, Verdict, build_graph, table_definition


class FixtureEncoder:
    def encode(self, inputs, **kwargs):
        return np.array([[1., 0.] for item in inputs])

    def predict(self, pairs):
        return [float("AL-01" in passage) for question, passage in pairs]


class FixtureModels:
    text = visual = visual_text = reranker = FixtureEncoder()

    def plan(self, question):
        return Plan(reads=["get_equipment_history"], want_ticket=True)

    def answer(self, state):
        return {"status": "answered", "answer": "AL-01 correspond à un chemin FC dégradé.",
                "citations": ["table"], "uncertainties": []}

    def verify(self, state):
        return Verdict(supported=True, supporting_citations=["table"], reason="La ligne AL-01 soutient la réponse.")


class RoadmapTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = self.root / "maintenance.sqlite"
        set_account(self.db, "technicien", "mot-de-test-fictif", "technicien", "san")
        self.session = login_user(self.db, "technicien", "mot-de-test-fictif")
        self.draft = {"equipment_id": service.EQUIPMENT, "title": "AL-01", "description": "Chemin FC dégradé"}

    def test_persistent_indexes_and_revision_isolation(self):
        index = SearchIndex(self.root / "qdrant", FixtureModels())
        buf = io.BytesIO()
        Image.new("RGB", (150, 100)).save(buf, "PNG")
        info = {"document": "test.pdf", "page": 1, "sha": "abc"}
        image = {**info, "id": "fig", "type": "image", "bytes": buf.getvalue()}
        table = {**info, "id": "tab", "type": "tableau", "rows": [["Code", "État"], ["AL-01", "Orange"]]}
        version = revision_key("test.pdf", "abc", False, "san")
        index.ensure(version, [], [table], [image])
        index.db.close()
        index = SearchIndex(self.root / "qdrant", FixtureModels())
        self.addCleanup(index.db.close)
        index.ensure(version, [], [table], [image])
        index.ensure("changed", [{**info, "id": "new", "type": "texte", "text": "nouveau"}], [], [])
        self.assertEqual(index.db.count("maintidoc_text", count_filter=version_filter(version)).count, 1)
        result = index.search(version, "AL-01", "", buf.getvalue(), [image], 2, 1)
        self.assertEqual([r["id"] for r in result["evidence"]], ["tab-R1", "fig"])
        self.assertIn("Code: AL-01", result["evidence"][0]["text"])
        result = index.search("changed", "AL-01", "", None, [], 2, 1)
        self.assertEqual([r["id"] for r in result["evidence"]], ["new-0"])

    def test_grant_exact_payload_actor_and_concurrent_retry(self):
        token = service.approve(self.db, self.session, self.draft)
        for actor, title in [("other", "AL-01"), (self.session, "AL-02")]:
            with self.assertRaises(PermissionError):
                service.create(self.db, actor, **{**self.draft, "title": title}, approval_token=token)
        with ThreadPoolExecutor(2) as pool:
            ids = list(pool.map(lambda _: service.create(self.db, self.session, **self.draft,
                                                        approval_token=token)["ticket_id"], range(2)))
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(len(service.open_tickets(self.db, self.session, service.EQUIPMENT)["tickets"]), 1)

    def test_reopen_two_revisions_of_the_same_manual(self):
        path = self.root / "manuals.sqlite"
        self.assertEqual(list_manuals(path, self.session), [])
        for digest in ("first", "second", "second"):
            save_manual(path, self.session, "manual.pdf", hashlib.sha256(digest.encode()).hexdigest(), digest.encode())
        self.assertEqual(list_manuals(path, self.session), [("manual.pdf", hashlib.sha256(s).hexdigest()) for s in (b"second", b"first")])
        self.assertEqual(read_manual(path, self.session, "manual.pdf", hashlib.sha256(b"first").hexdigest()), b"first")

    def test_image_selection_uses_text_and_visual_page_ranks(self):
        texts = [{"page": 5, "id": "alarm-table", "text": "AL-01"}]
        figures = [{"page": 4, "id": "controller"}, {"page": 5, "id": "alarm-panel"}]
        result = select_evidence(texts, [figures], figures, page_limit=2, image_limit=1)
        self.assertEqual(result["images"][0]["id"], "alarm-panel")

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
        state = self.graph(model, lambda name, args: {}).invoke(
            {"question": "ticket"}, {"configurable": {"thread_id": "invalid"}})
        self.assertEqual(state["attempt"], 2)
        self.assertEqual(state["answer"]["status"], "needs_clarification")
        self.assertNotIn("draft", state)

    def graph(self, model, tool):
        def search(question, attempt):
            return {"pages": [{"page": 5}], "images": [], "evidence": [
                {"id": "table", "document": "SAN-MAN-001", "page": 5, "text": "AL-01 : chemin FC dégradé"}]}
        return build_graph(search, model, tool)

    def test_graph_with_real_mcp_and_approval(self):
        tool = partial(call_tool, self.db, self.session)
        graph = self.graph(FixtureModels(), tool)
        config = {"configurable": {"thread_id": "approved"}}
        state = graph.invoke({"question": "AL-01, historique et ticket ?"}, config)
        self.assertIn("__interrupt__", state)
        self.assertIn("INC-104", state["records"][0]["text"])
        self.assertEqual(tool("get_open_tickets", {"equipment_id": service.EQUIPMENT})["tickets"], [])
        token = service.approve(self.db, self.session, state["draft"])
        state = graph.invoke(Command(resume=token), config)
        self.assertEqual(state["ticket"]["status"], "open")
        self.assertEqual(len(tool("get_open_tickets", {"equipment_id": service.EQUIPMENT})["tickets"]), 1)

    def test_graph_can_cancel_and_withhold_unsupported_answers(self):
        model = FixtureModels()
        graph = self.graph(model, lambda name, args: {})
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
