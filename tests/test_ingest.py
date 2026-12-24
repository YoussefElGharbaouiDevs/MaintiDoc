import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import pymupdf
from PIL import Image

from cybersecassist.knowledge import ingest as ingest_module
from cybersecassist.knowledge.ingest import ingest, load_markdown, load_stix, pack, read_chunks

METADATA = ("source_id", "title", "publisher", "source_url", "licence_status", "attribution", "document_version",
            "publication_date", "retrieved_at", "language", "document_type", "groups", "sha256", "section", "id")


def entry_for(source_id, files):
    return {"id": source_id, "title": f"Titre {source_id}", "publisher": "Test", "version": "1", "published": "2025",
            "downloaded": "2026-12-17", "licence": "CC BY 4.0", "licence_status": "verified", "attribution": "Test",
            "files": files}


def grid(page, top, rows, widths=(60, 160, 260)):
    x = [72, 72 + widths[0], 72 + widths[0] + widths[1], 72 + sum(widths)]
    for index, row in enumerate(rows):
        y = top + 24 * index
        for column, value in enumerate(row):
            page.insert_text((x[column] + 4, y + 16), value, fontsize=9)
    for index in range(len(rows) + 1):
        page.draw_line((x[0], top + 24 * index), (x[-1], top + 24 * index))
    for position in x:
        page.draw_line((position, top), (position, top + 24 * len(rows)))


def sample_pdf():
    doc = pymupdf.open()
    picture = io.BytesIO()
    Image.new("RGB", (200, 120), "navy").save(picture, "PNG")
    for number in range(1, 4):
        page = doc.new_page()
        page.insert_text((72, 30), "Guide de test - en-tête", fontsize=8)
        page.insert_text((300, 820), f"Page {number}", fontsize=8)
    doc[0].insert_text((72, 100), "1. Préparer", fontsize=14)
    doc[0].insert_text((72, 130), "Il faut préparer les équipes avant tout incident.", fontsize=10)
    doc[1].insert_text((72, 100), "1.1. Contacts", fontsize=12)
    doc[1].insert_text((72, 130), "Tenir à jour la liste des contacts d’urgence.", fontsize=10)
    grid(doc[1], 400, [["Code", "Mesure", "Note"], ["A1", "Sauvegarder", "Hors ligne"], ["A2", "Isoler", "Couper le"]])
    grid(doc[2], 150, [["", "", "réseau"], ["A3", "Signaler", "Au CERT"]])
    doc[2].insert_text((72, 300), "2. Répondre", fontsize=14)
    doc[2].insert_text((72, 330), "Contenir puis éradiquer la menace.", fontsize=10)
    doc[2].insert_image(pymupdf.Rect(72, 400, 272, 520), stream=picture.getvalue())
    doc[2].insert_text((72, 540), "Figure 1: Cycle de réponse", fontsize=9)
    doc.set_toc([[1, "1. Préparer", 1], [2, "1.1. Contacts", 2], [1, "2. Répondre", 3]])
    return doc.tobytes()


STIX = {"type": "bundle", "objects": [
    {"type": "x-mitre-tactic", "id": "x-mitre-tactic--1", "name": "Initial Access", "x_mitre_shortname": "initial-access"},
    {"type": "attack-pattern", "id": "attack-pattern--p", "name": "Phishing",
     "description": "Adversaries may send [phishing](https://attack.mitre.org/techniques/T1566) messages.(Citation: Ref)",
     "kill_chain_phases": [{"phase_name": "initial-access"}], "x_mitre_platforms": ["Windows"],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1566", "url": "https://attack.mitre.org/techniques/T1566"}]},
    {"type": "attack-pattern", "id": "attack-pattern--s", "name": "Spearphishing Attachment", "description": "Attachment.",
     "kill_chain_phases": [{"phase_name": "initial-access"}],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1566.001"}]},
    {"type": "attack-pattern", "id": "attack-pattern--old", "name": "Retirée", "revoked": True,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
    {"type": "course-of-action", "id": "course-of-action--m", "name": "User Training", "description": "Train users.",
     "external_references": [{"source_name": "mitre-attack", "external_id": "M1017"}]},
    {"type": "relationship", "id": "relationship--1", "relationship_type": "subtechnique-of",
     "source_ref": "attack-pattern--s", "target_ref": "attack-pattern--p"},
    {"type": "relationship", "id": "relationship--2", "relationship_type": "mitigates",
     "source_ref": "course-of-action--m", "target_ref": "attack-pattern--s",
     "description": "Teach users to report attachments.(Citation: Ref)"},
    {"type": "relationship", "id": "relationship--3", "relationship_type": "mitigates",
     "source_ref": "course-of-action--m", "target_ref": "attack-pattern--old"},
    {"type": "x-mitre-analytic", "id": "x-mitre-analytic--1", "description": "Office spawns\nPowerShell.(Citation: Ref)",
     "x_mitre_platforms": ["Windows"], "x_mitre_log_source_references": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=1"}],
     "external_references": [{"source_name": "mitre-attack", "external_id": "AN0001"}]},
    {"type": "x-mitre-detection-strategy", "id": "x-mitre-detection-strategy--1", "name": "Detect attachments",
     "x_mitre_analytic_refs": ["x-mitre-analytic--1"],
     "external_references": [{"source_name": "mitre-attack", "external_id": "DET0001"}]},
    {"type": "relationship", "id": "relationship--4", "relationship_type": "detects",
     "source_ref": "x-mitre-detection-strategy--1", "target_ref": "attack-pattern--s"}]}

MARKDOWN = """# A01:2025 Contrôle d’accès ![icon](../assets/icon.png){: style="height:80px"}

## Description

Le contrôle d’accès applique une politique
sur plusieurs lignes, voir [OWASP](https://owasp.org).

<table>
  <tr><td>CWEs Mapped</td><td>Total CVEs</td></tr>
  <tr><td>40</td><td>1,839</td></tr>
</table>

## Références

| Nom | Lien |
|-----|------|
| ASVS | V8 |
"""


class IngestTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "corpus"
        self.output = Path(directory.name) / "ingested"
        self.images = Path(directory.name) / "images"

    def add_file(self, source_id, name, content, role="content"):
        path = self.root / source_id / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return {"url": f"https://example.test/{name}", "path": f"{source_id}/{name}", "role": role,
                "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}

    def test_pdf_sections_tables_footers_and_figures(self):
        item = self.add_file("guide", "guide.pdf", sample_pdf())
        data = {"sources": [entry_for("guide", [item, self.add_file("guide", "LICENSE", b"licence", "licence")])]}
        self.assertEqual(ingest(data, self.root, self.output)["guide"]["status"], "ingested")
        chunks = read_chunks("guide", self.output)
        for chunk in chunks:
            self.assertTrue(set(METADATA) <= set(chunk), chunk["id"])
            self.assertNotIn("en-tête", chunk["text"])
            self.assertNotIn("Page ", chunk["text"])
        texts = {chunk["section"]: chunk["text"] for chunk in chunks if chunk["type"] == "texte"}
        self.assertIn("1. Préparer › 1.1. Contacts", texts)
        self.assertIn("liste des contacts", texts["1. Préparer › 1.1. Contacts"])
        self.assertIn("Contenir", texts["2. Répondre"])
        rows = [chunk["text"] for chunk in chunks if chunk["type"] == "tableau"]
        self.assertEqual(rows, ["Code: A1 | Mesure: Sauvegarder | Note: Hors ligne",
                                "Code: A2 | Mesure: Isoler | Note: Couper le réseau",
                                "Code: A3 | Mesure: Signaler | Note: Au CERT"])
        figure = next(chunk for chunk in chunks if chunk["type"] == "image")
        self.assertEqual((figure["text"], figure["page"]), ("Figure 1: Cycle de réponse", 3))
        self.assertTrue((self.output / "guide" / "images" / figure["image"]).is_file())

    def test_table_rows_and_figures_take_the_heading_above_them(self):
        doc = pymupdf.open()
        page = doc.new_page()
        picture = io.BytesIO()
        Image.new("RGB", (200, 120), "navy").save(picture, "PNG")
        page.insert_text((72, 80), "Containment", fontsize=14)
        grid(page, 100, [["Step", "Action", ""], ["1", "Isolate", "now"]])
        page.insert_image(pymupdf.Rect(72, 170, 272, 290), stream=picture.getvalue())
        page.insert_text((72, 330), "Recovery", fontsize=14)
        page.insert_text((72, 350), "Restore from backup.", fontsize=10)
        grid(page, 380, [["Step", "Action", ""], ["2", "Restore", "last"], ["", "Closing", ""], ["3", "Review", "after"]])
        doc.set_toc([[1, "Containment", 1], [1, "Recovery", 1], [1, "Closing", 1]])  # « Closing » est dans une ligne.
        item = self.add_file("guide", "guide.pdf", doc.tobytes())
        ingest({"sources": [entry_for("guide", [item])]}, self.root, self.output)
        chunks = read_chunks("guide", self.output)
        section = {c["text"].split(" | ")[0]: c["section"] for c in chunks if c["type"] == "tableau"}
        self.assertEqual((section["Step: 1"], section["Step: 2"], section["Step: 3"]), ("Containment", "Recovery", "Closing"))
        self.assertEqual([c["section"] for c in chunks if c["type"] == "image"], ["Containment"])
        self.assertEqual({c["section"]: c["text"] for c in chunks if c["type"] == "texte"}["Recovery"], "Restore from backup.")

    def test_two_pdfs_in_one_source_keep_distinct_passages(self):
        items = [self.add_file("guide", name, sample_pdf()) for name in ("a.pdf", "b.pdf")]
        ingest({"sources": [entry_for("guide", items)]}, self.root, self.output)
        chunks = read_chunks("guide", self.output)
        self.assertEqual(len({c["id"] for c in chunks}), len(chunks))
        self.assertEqual(len(list((self.output / "guide" / "images").iterdir())), 2)

    def test_code_blocks_are_not_headings_or_tables(self):
        text = "# Titre\n\nAvant.\n\n```bash\n# commentaire\n| pipe\necho '<script>'\n```\n\nAprès.\n"
        item = self.add_file("md", "a.md", text.encode())
        chunks = load_markdown(self.root / item["path"], entry_for("md", [item]), item)
        self.assertEqual({c["section"] for c in chunks}, {"Titre"})
        self.assertIn("# commentaire | pipe echo '<script>'", chunks[0]["text"])
        self.assertIn("Après.", chunks[0]["text"])

    def test_ingest_is_incremental_and_refuses_changed_files(self):
        item = self.add_file("doc", "a.md", MARKDOWN.encode())
        data = {"sources": [entry_for("doc", [item])]}
        self.assertEqual(ingest(data, self.root, self.output)["doc"]["status"], "ingested")
        self.assertEqual(ingest(data, self.root, self.output)["doc"]["status"], "up to date")
        (self.root / "doc" / "a.md").write_text("# modifié", encoding="utf-8")
        self.assertEqual(ingest(data, self.root, self.output, force=True)["doc"]["status"],
                         "refused: missing or changed file")
        self.assertTrue(read_chunks("doc", self.output))  # La version précédente reste en place.

    def test_markdown_headings_and_both_table_forms(self):
        item = self.add_file("owasp", "A01.md", MARKDOWN.encode())
        chunks = load_markdown(self.root / item["path"], entry_for("owasp", [item]), item)
        text = next(c for c in chunks if c["type"] == "texte" and c["section"].endswith("Description"))
        self.assertEqual(text["section"], "A01:2025 Contrôle d’accès › Description")
        self.assertEqual(text["text"], "Le contrôle d’accès applique une politique sur plusieurs lignes, voir OWASP.")
        rows = [c["text"] for c in chunks if c["type"] == "tableau"]
        self.assertEqual(rows, ["CWEs Mapped: 40 | Total CVEs: 1,839", "Nom: ASVS | Lien: V8"])

    def test_stix_techniques_mitigations_and_revoked_objects(self):
        item = self.add_file("attack", "attack.json", json.dumps(STIX).encode())
        chunks = load_stix(self.root / item["path"], entry_for("attack", [item]), item)
        by_id = {c["id"]: c for c in chunks}
        technique = by_id["attack/T1566.001-technique-0"]
        self.assertTrue(technique["text"].startswith("T1566.001 Phishing: Spearphishing Attachment. Tactics: Initial Access."))
        self.assertEqual((technique["parent_id"], technique["tactics"]), ("T1566", ["Initial Access"]))
        self.assertEqual(by_id["attack/T1566-technique-0"]["text"].split("\n\n")[1], "Adversaries may send phishing messages.")
        self.assertIn("M1017 User Training: Teach users to report attachments.", by_id["attack/T1566.001-mitigation-0"]["text"])
        self.assertIn("attack/M1017-mitigation-0", by_id)
        detection = by_id["attack/T1566.001-detection-0"]["text"]
        self.assertIn("DET0001 Detect attachments", detection)
        self.assertIn("AN0001 [Windows] Office spawns PowerShell. Logs: WinEventLog:Sysmon (EventCode=1).", detection)
        self.assertFalse(any("T9999" in c["id"] or "Citation" in c["text"] for c in chunks))

    def test_pack_respects_the_size_limit(self):
        long = "Phrase de test numéro un. " * 200
        parts = pack(["court", long, "fin"], limit=300)
        self.assertTrue(all(len(part) <= 300 for part in parts))
        self.assertEqual(parts[0].split("\n\n")[0], "court")
        self.assertTrue(parts[-1].endswith("fin"))


class FalseTableTests(unittest.TestCase):
    def test_a_layout_read_as_a_table_that_loses_words_is_rejected(self):
        area = "Si vous êtes victime changez immédiatement vos mots de passe et prévenez votre service informatique"
        self.assertTrue(ingest_module._keeps_words([["Si vous êtes victime", "changez immédiatement vos mots de passe"],
                                                    ["et prévenez", "votre service informatique"]], area))
        self.assertFalse(ingest_module._keeps_words([["Si vous", "vic"], ["serv", "info"]], area))
        self.assertTrue(ingest_module._keeps_words([["1", "2"]], "1 2"))  # Tableau sans mot : gardé.


if __name__ == "__main__":
    unittest.main()
