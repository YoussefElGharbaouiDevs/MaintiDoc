import hashlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image

from cybersecassist import settings
from cybersecassist.knowledge.retrieval import (TEXT_COLLECTION, SearchIndex, revision_key, select_evidence,
                                                version_filter)
from cybersecassist.knowledge.sources import list_manuals, read_manual, save_manual
from tests.fixtures import AnalystCase, FixtureModels


class RetrievalTests(AnalystCase):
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
        self.assertEqual(index.db.count(TEXT_COLLECTION, count_filter=version_filter(version)).count, 1)
        result = index.search(version, "AL-01", "", buf.getvalue(), [image], 2, 1)
        self.assertEqual([r["id"] for r in result["evidence"]], ["tab-R1", "fig"])
        self.assertIn("Code: AL-01", result["evidence"][0]["text"])
        result = index.search("changed", "AL-01", "", None, [], 2, 1)
        self.assertEqual([r["id"] for r in result["evidence"]], ["new-0"])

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


class RerankerChoiceTests(unittest.TestCase):
    def test_finetuned_model_when_present_then_original_and_override(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"CYBERSEC_DATA_DIR": folder}):
            os.environ.pop("CYBERSEC_RERANKER", None)
            self.assertEqual(settings.reranker_name(), settings.BASE_RERANKER)
            model = settings.data_dir() / "models" / settings.FINETUNED_RERANKER
            model.mkdir(parents=True)
            (model / "config.json").write_text("{}")
            self.assertEqual(settings.reranker_name(), str(model))
            os.environ["CYBERSEC_RERANKER"] = "autre"
            self.assertEqual(settings.reranker_name(), "autre")


if __name__ == "__main__":
    unittest.main()
