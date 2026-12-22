import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from cybersecassist.knowledge.corpus import fetch, load_manifest, manifest_entry, save_manifest, verify

PAYLOADS = {"https://example.test/guide.pdf": b"%PDF-1.7 guide", "https://example.test/LICENSE": b"licence"}
SOURCE = {"id": "demo", "title": "Guide", "publisher": "Test", "version": "1", "licence": "CC BY 4.0",
          "licence_status": "verified", "attribution": "Test",
          "files": [{"url": url, "path": "demo/" + url.rsplit("/", 1)[1], "sha256": None, "bytes": None}
                    for url in PAYLOADS]}


def fake_download(url, target):
    Path(target).write_bytes(PAYLOADS[url])


class CorpusTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.manifest = self.root / "manifest.yaml"
        self.write({"version": 1, "sources": [copy.deepcopy(SOURCE)]})

    def write(self, data):
        self.manifest.write_text("# en-tête conservé\n" + yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    def test_project_manifest_is_valid_and_fully_hashed(self):
        data = load_manifest()
        files = [item for entry in data["sources"] for item in entry["files"]]
        self.assertGreaterEqual(len(data["sources"]), 7)
        self.assertTrue(all(len(item["sha256"] or "") == 64 for item in files))

    def test_record_then_verify_and_skip_present_files(self):
        data = load_manifest(self.manifest)
        self.assertEqual({s for _, s in fetch(data, self.root / "corpus", download=fake_download)},
                         {"no hash: run fetch --record"})
        fetch(data, self.root / "corpus", record=True, download=fake_download)
        save_manifest(data, self.manifest)
        self.assertTrue(self.manifest.read_text(encoding="utf-8").startswith("# en-tête conservé\n"))
        data = load_manifest(self.manifest)
        self.assertEqual(data["sources"][0]["files"][0]["sha256"], hashlib.sha256(PAYLOADS["https://example.test/guide.pdf"]).hexdigest())
        self.assertEqual({s for _, s in verify(data, self.root / "corpus")}, {"ok"})
        self.assertEqual({s for _, s in fetch(data, self.root / "corpus", download=None)}, {"present"})

    def test_one_unreachable_site_does_not_stop_the_others(self):
        def flaky(url, target):
            if url.endswith("guide.pdf"):
                raise subprocess.CalledProcessError(22, "curl")
            fake_download(url, target)
        data = load_manifest(self.manifest)
        report = dict(fetch(data, self.root / "corpus", record=True, download=flaky))
        self.assertEqual(report.pop("demo/guide.pdf"), "download failed (curl exit 22)")
        self.assertTrue(report)
        self.assertEqual(set(report.values()), {"downloaded, hash recorded"})

    def test_changed_upstream_file_is_rejected_and_not_kept(self):
        data = load_manifest(self.manifest)
        data["sources"][0]["files"][0]["sha256"] = "0" * 64
        report = dict(fetch(data, self.root / "corpus", only=["demo"], record=True, download=fake_download))
        self.assertEqual(report["demo/guide.pdf"], "hash mismatch: rejected")
        self.assertFalse((self.root / "corpus/demo/guide.pdf").exists())
        self.assertEqual(list((self.root / "corpus/demo").glob("*.part")), [])

    def test_only_listed_unchanged_files_have_a_manifest_entry(self):
        data = load_manifest(self.manifest)
        fetch(data, self.root / "corpus", record=True, download=fake_download)
        path = self.root / "corpus/demo/guide.pdf"
        self.assertEqual(manifest_entry(data, self.root / "corpus", path)["id"], "demo")
        path.write_bytes(b"modified")
        self.assertIsNone(manifest_entry(data, self.root / "corpus", path))
        other = self.root / "corpus/demo/unlisted.pdf"
        other.write_bytes(b"x")
        self.assertIsNone(manifest_entry(data, self.root / "corpus", other))

    def test_invalid_entries_are_refused(self):
        for change in ({"path": "../outside.pdf"}, {"path": "other/guide.pdf"}, {"url": "http://example.test/guide.pdf"}):
            source = copy.deepcopy(SOURCE)
            source["files"][0].update(change)
            self.write({"version": 1, "sources": [source]})
            with self.assertRaises(ValueError):
                load_manifest(self.manifest)
        self.write({"version": 1, "sources": [{**copy.deepcopy(SOURCE), "licence_status": "unknown"}]})
        with self.assertRaises(ValueError):
            load_manifest(self.manifest)


if __name__ == "__main__":
    unittest.main()
