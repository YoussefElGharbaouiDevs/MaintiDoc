import unittest
from concurrent.futures import ThreadPoolExecutor
from functools import partial

from langgraph.types import Command

from cybersecassist.services.maintenance import store as service
from cybersecassist.services.maintenance.client import call_tool
from tests.fixtures import AnalystCase, FixtureModels, fixture_graph


class McpServiceTests(AnalystCase):
    def test_grant_exact_payload_actor_and_concurrent_retry(self):
        token = service.approve(self.db, self.session, self.draft)
        for actor, title in [("other", "AL-01"), (self.session, "AL-02")]:
            with self.assertRaises(PermissionError):
                service.create(self.db, actor, **{**self.draft, "title": title}, approval_token=token)
        with ThreadPoolExecutor(2) as pool:
            ids = list(pool.map(lambda _: service.create(self.db, self.session, **self.draft,
                                                        approval_token=token)["ticket_id"], range(2)))
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(len(service.open_tickets(self.db, self.session, service.equipment())["tickets"]), 1)

    def test_graph_with_real_mcp_and_approval(self):
        tool = partial(call_tool, self.db, self.session)
        graph = fixture_graph(FixtureModels(), tool)
        config = {"configurable": {"thread_id": "approved"}}
        state = graph.invoke({"question": "AL-01, historique et ticket ?"}, config)
        self.assertIn("__interrupt__", state)
        self.assertIn("INC-104", state["records"][0]["text"])
        self.assertEqual(tool("get_open_tickets", {"equipment_id": service.equipment()})["tickets"], [])
        token = service.approve(self.db, self.session, state["draft"])
        state = graph.invoke(Command(resume=token), config)
        self.assertEqual(state["ticket"]["status"], "open")
        self.assertEqual(len(tool("get_open_tickets", {"equipment_id": service.equipment()})["tickets"]), 1)


if __name__ == "__main__":
    unittest.main()
