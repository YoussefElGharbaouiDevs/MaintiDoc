"""Ingestion du corpus : fichiers du manifeste → fragments avec métadonnées de source (conception §6).

Chaque source produit <data>/ingested/<id>/chunks.jsonl (et images/*.png pour les figures des PDF).
Un fichier absent du manifeste ou modifié depuis son téléchargement est refusé.
"""
import argparse
import hashlib
import io
import json
import re
import shutil
from collections import Counter, defaultdict
from pathlib import Path

import pymupdf
from PIL import Image

from cybersecassist.knowledge.corpus import load_manifest, manifest_entry
from cybersecassist.settings import corpus_dir, data_dir

INGEST_VERSION = "i2"  # À incrémenter quand le découpage ou les métadonnées changent.
CHUNK_CHARS = 1200
MIN_IMAGE = (120, 85)
DEFAULT_GROUPS = ["all"]  # Corpus public : visible par tous les groupes.


def ingested_dir():
    return data_dir() / "ingested"


# ---------------------------------------------------------------- découpage commun

def pack(paragraphs, limit=CHUNK_CHARS):
    """Regroupe des paragraphes jusqu’à `limit` caractères ; coupe aux phrases un paragraphe trop long."""
    pieces = []
    for paragraph in paragraphs:
        paragraph = paragraph.strip()
        if len(paragraph) <= limit:
            pieces.append(paragraph)
            continue
        sentence_group = ""
        for sentence in re.split(r"(?<=[.!?;])\s+", paragraph):
            while len(sentence) > limit:
                if sentence_group:
                    pieces.append(sentence_group)
                    sentence_group = ""
                pieces.append(sentence[:limit])
                sentence = sentence[limit:]
            if sentence_group and len(sentence_group) + len(sentence) + 1 > limit:
                pieces.append(sentence_group)
                sentence_group = sentence
            else:
                sentence_group = f"{sentence_group} {sentence}".strip()
        if sentence_group:
            pieces.append(sentence_group)
    chunks, current = [], ""
    for piece in filter(None, pieces):
        if current and len(current) + len(piece) + 2 > limit:
            chunks.append(current)
            current = piece
        else:
            current = f"{current}\n\n{piece}" if current else piece
    if current:
        chunks.append(current)
    return chunks


def row_text(header, row):
    return " | ".join(f"{label}: {value}" if label else value
                      for label, value in zip(header, row) if value)


def base_metadata(entry, item):
    return {"source_id": entry["id"], "title": entry["title"], "publisher": entry["publisher"],
            "source_url": item["url"], "licence_status": entry["licence_status"],
            "attribution": entry["attribution"], "document_version": entry["version"],
            "publication_date": str(entry.get("published", "")), "retrieved_at": entry.get("downloaded"),
            "language": entry.get("language", "en"), "document_type": entry.get("kind", "guidance"),
            "groups": entry.get("groups", DEFAULT_GROUPS), "sha256": item["sha256"]}


# ---------------------------------------------------------------- PDF

def _footer_key(line):
    """Ligne d’en-tête ou de pied sans ses numéros (les numéros de page varient)."""
    return re.sub(r"\d+", "#", line.strip())


def _boilerplate(doc):
    """Lignes répétées en haut ou en bas de page sur au moins 40 % des pages (en-têtes, pieds)."""
    counts = Counter()
    for page in doc:
        lines = [line.strip() for line in page.get_text().splitlines() if line.strip()]
        counts.update({_footer_key(line) for line in lines[:3] + lines[-3:]})
    threshold = max(3, doc.page_count * 0.4)
    return {key for key, count in counts.items() if count >= threshold}


def _norm(text):
    return re.sub(r"\W+", " ", text).strip().lower()


def _keeps_words(rows, area_text):
    """Faux si les cellules perdent une bonne part des mots de la zone : mise en page en encadrés, pas un vrai tableau."""
    area = Counter(re.findall(r"\w{3,}", area_text))
    kept = area & Counter(re.findall(r"\w{3,}", " ".join(cell for row in rows for cell in row)))
    return sum(kept.values()) >= 0.6 * sum(area.values())


def _page_tables(page):
    found = []
    try:
        for table in page.find_tables().tables:
            box = pymupdf.Rect(table.bbox)
            cells = [[re.sub(r"\s+", " ", str(cell or "")).strip() for cell in row] for row in table.extract()]
            bottoms = [row.bbox[3] for row in table.rows] if len(table.rows) == len(cells) else [box.y0 + 1] * len(cells)
            rows = [row for row in cells if any(row)]
            ends = [bottom - 2 for bottom, row in zip(bottoms, cells) if any(row)]
            band = page.rect.height * 0.08
            if rows and not (box.y1 <= page.rect.y0 + band or box.y0 >= page.rect.y1 - band) \
                    and _keeps_words(rows, page.get_text(clip=box)):
                found.append((box, rows, ends))
    except Exception:
        pass  # Le détecteur de tableaux échoue sur certaines pages ; le texte reste indexé.
    return found


class _Rows:
    """Lignes de tableau d’une source ; fusionne les lignes de continuation (première cellule vide),
    y compris d’une page à l’autre, et reprend l’en-tête d’un tableau poursuivi sans en-tête."""

    def __init__(self):
        self.header, self.rows = None, []

    def table(self, rows, page, sections):
        """sections : une par ligne, selon la position de la ligne sous les titres de la page."""
        first = rows[0]
        if self.header and len(first) == len(self.header) and first == self.header:
            rows, sections = rows[1:], sections[1:]
        elif self.header and len(first) == len(self.header) and not first[0]:
            pass  # Suite du tableau de la page précédente, sans en-tête répété.
        elif len(rows) >= 2:
            self.header, rows, sections = first, rows[1:], sections[1:]
        else:
            self.header = None
        for row, section in zip(rows, sections):
            continuation = self.rows and self.header and len(row) == len(self.header) and not row[0] \
                and self.rows[-1]["cells"] is not None and len(self.rows[-1]["cells"]) == len(row)
            if continuation:
                previous = self.rows[-1]["cells"]
                self.rows[-1]["cells"] = [f"{a} {b}".strip() for a, b in zip(previous, row)]
            else:
                self.rows.append({"cells": row, "header": self.header, "page": page, "section": section})


def _heading_top(page, title):
    """Position d’un titre du sommaire absent des blocs de texte, par exemple placé dans une ligne de tableau."""
    found = page.search_for(title)
    return found[0].y0 if found else None


def load_pdf(path, entry, item, images_dir):
    data = Path(path).read_bytes()
    doc = pymupdf.open(stream=data, filetype="pdf")
    meta = base_metadata(entry, item)
    # Plusieurs PDF dans une source : le nom du fichier distingue des passages qui auraient le même numéro.
    prefix = f"{entry['id']}/" + (f"{Path(item['path']).stem}-" if item.get("several") else "")
    boilerplate = _boilerplate(doc)
    toc = doc.get_toc()
    headings = defaultdict(list)  # Un même titre peut exister à plusieurs niveaux : on garde le couple.
    for level, title, page in toc:
        headings[page].append((level, title.strip()))
    section_path, chunks, paragraphs, seen_images, table_rows = [], [], [], set(), _Rows()

    def current_section():
        return " › ".join(section_path) if section_path else entry["title"]

    def flush():
        """Le texte s’accumule d’une page à l’autre et n’est découpé qu’au changement de section."""
        if paragraphs:
            first_page = paragraphs[0][0]
            for text in pack([text for _, text in paragraphs]):
                chunks.append({**meta, "id": f"{prefix}p{first_page:03d}-t{len(chunks):04d}", "type": "texte",
                               "page": first_page, "section": current_section(), "text": text})
            paragraphs.clear()

    def enter(heading, top=None):
        level, title = heading
        flush()
        del section_path[level - 1:]
        section_path.append(title)
        timeline.append((timeline[-1][0] if top is None else top, current_section()))

    def section_at(y):
        """Section d’un tableau ou d’une figure : le dernier titre situé au-dessus, pas le dernier de la page."""
        return [section for top, section in sorted(timeline, key=lambda pair: pair[0]) if top <= y][-1]

    for page_index, page in enumerate(doc):
        number = page_index + 1
        timeline = [(float("-inf"), current_section())]
        tables = _page_tables(page)
        pending = list(headings.get(number, []))
        for x0, y0, x1, y1, text, _, block_type in page.get_text("blocks", sort=True):
            if block_type != 0:
                continue
            box = pymupdf.Rect(x0, y0, x1, y1)
            if any((box & rect).get_area() > 0.5 * box.get_area() for rect, *_ in tables if box.intersects(rect)):
                continue
            lines = [line.strip() for line in text.splitlines()
                     if line.strip() and _footer_key(line) not in boilerplate and not line.strip().isdigit()]
            if not lines:
                continue
            block = " ".join(lines)
            match = next((h for h in pending if _norm(h[1]) and _norm(block).startswith(_norm(h[1]))), None)
            if match:
                index = pending.index(match)
                for skipped in pending[:index]:  # Titres précédents non retrouvés : on garde l’ordre du sommaire.
                    enter(skipped, _heading_top(page, skipped[1]))
                del pending[:index + 1]
                enter(match, y0)
                title = match[1]
                block = block[len(title):].strip() if block.lower().startswith(title.lower()) else ""
                if not block:
                    continue
            paragraphs.append((number, block))
        for heading in pending:  # Titre absent des blocs : la section change quand même.
            enter(heading, _heading_top(page, heading[1]))
        for _, rows, ends in tables:
            table_rows.table(rows, number, [section_at(end) for end in ends])
        captions = re.findall(r"^\s*((?:Figure|Fig\.)\s*\d+[.:]?[^\n]*)", page.get_text(), re.MULTILINE)
        page_images = []
        for image_index, info in enumerate(page.get_images(full=True), 1):
            if info[2] < MIN_IMAGE[0] or info[3] < MIN_IMAGE[1] or info[0] in seen_images:
                continue
            seen_images.add(info[0])
            try:
                picture = Image.open(io.BytesIO(doc.extract_image(info[0])["image"])).convert("RGB")
            except Exception:
                continue
            if picture.width < MIN_IMAGE[0] or picture.height < MIN_IMAGE[1]:
                continue
            identifier = f"{prefix}p{number:03d}-img{image_index:02d}"
            target = Path(images_dir) / (identifier.split("/", 1)[1] + ".png")
            placed = page.get_image_rects(info[0])
            section = section_at(placed[0].y0) if placed else current_section()
            target.parent.mkdir(parents=True, exist_ok=True)
            picture.save(target, format="PNG")
            page_images.append({**meta, "id": identifier, "type": "image", "page": number,
                                "section": section, "image": target.name,
                                "width": picture.width, "height": picture.height, "text": section})
        if len(page_images) == len(captions) == 1:
            page_images[0]["text"] = captions[0].strip()
        chunks.extend(page_images)
    flush()
    for index, row in enumerate(table_rows.rows, 1):
        header, cells = row["header"], row["cells"]
        text = row_text(header, cells) if header else " | ".join(cell for cell in cells if cell)
        if text:
            chunks.append({**meta, "id": f"{prefix}p{row['page']:03d}-r{index:04d}", "type": "tableau",
                           "page": row["page"], "section": row["section"], "text": text})
    doc.close()
    return chunks


# ---------------------------------------------------------------- Markdown (OWASP)

MD_NOISE = [(re.compile(r"!\[[^\]]*\]\([^)]*\)(\{[^}]*\})?"), ""),        # images et attributs mkdocs
            (re.compile(r"\{:[^}]*\}"), ""),
            (re.compile(r"\[([^\]]+)\]\([^)]*\)"), r"\1"),                   # liens → texte
            (re.compile(r"<[^>]+>"), " ")]


def clean_markdown(text):
    for pattern, replacement in MD_NOISE:
        text = pattern.sub(replacement, text)
    return re.sub(r"[ \t]+", " ", text).strip()


def _table_cells(line):
    return [clean_markdown(cell) for cell in line.strip().strip("|").split("|")]


def html_tables(text):
    """Remplace chaque <table> HTML simple par un tableau Markdown, pour le même traitement par lignes."""
    def convert(match):
        rows = []
        for row in re.findall(r"<tr[^>]*>(.*?)</tr>", match.group(0), re.S | re.I):
            cells = [clean_markdown(" ".join(cell.split())) for cell in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S | re.I)]
            if cells:
                rows.append("| " + " | ".join(cell.replace("|", "/") for cell in cells) + " |")
        return "\n" + "\n".join(rows) + "\n"
    return re.sub(r"<table[^>]*>.*?</table>", convert, text, flags=re.S | re.I)


def load_markdown(path, entry, item, images_dir=None):
    meta = base_metadata(entry, item)
    document = Path(item["path"]).stem
    section_path, chunks, paragraphs, table = [], [], [], []
    current, fenced = [], False

    def section():
        return " › ".join(section_path) if section_path else document

    def flush_text():
        if current:
            paragraphs.append(" ".join(current))
            current.clear()

    def flush_all():
        flush_text()
        for text in pack([p for p in paragraphs if p]):
            chunks.append({**meta, "id": f"{entry['id']}/{document}-t{len(chunks):04d}", "type": "texte",
                           "page": None, "document": document, "section": section(), "text": text})
        paragraphs.clear()

    def flush_table():
        if len(table) >= 2:
            header, *body = table
            for row in body:
                chunks.append({**meta, "id": f"{entry['id']}/{document}-t{len(chunks):04d}", "type": "tableau",
                               "page": None, "document": document, "section": section(),
                               "text": row_text(header, row)})
        table.clear()

    for raw in html_tables(Path(path).read_text(encoding="utf-8")).splitlines():
        line = raw.rstrip()
        if line.lstrip().startswith(("```", "~~~")) or fenced:  # Code : ni titre, ni tableau, ni balise à retirer.
            flush_table()
            if line.lstrip().startswith(("```", "~~~")):
                fenced = not fenced
            if line.strip():
                current.append(line.strip())
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if line.lstrip().startswith("|"):
            flush_text()
            if not re.fullmatch(r"\s*\|?[\s:|-]+\|?\s*", line):
                table.append(_table_cells(line))
            continue
        flush_table()
        if heading:
            flush_all()
            level, title = len(heading.group(1)), clean_markdown(heading.group(2))
            del section_path[level - 1:]
            section_path.append(title)
        elif not line.strip():
            flush_text()
        else:
            text = clean_markdown(line)
            if text:
                current.append(text)
    flush_table()
    flush_all()
    return chunks


# ---------------------------------------------------------------- STIX (MITRE ATT&CK)

def clean_stix(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?code>", "`", text)
    return re.sub(r"[ \t]+", " ", re.sub(r"<[^>]+>", "", text)).strip()


def _attack_id(item):
    reference = next((r for r in item.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})
    return reference.get("external_id"), reference.get("url")


def _active(item):
    return not item.get("revoked") and not item.get("x_mitre_deprecated")


def load_stix(path, entry, item, images_dir=None):
    meta = base_metadata(entry, item)
    with open(path, encoding="utf-8") as source:
        objects = json.load(source)["objects"]
    by_id = {o["id"]: o for o in objects}
    tactics = {o["x_mitre_shortname"]: o["name"] for o in objects if o["type"] == "x-mitre-tactic"}
    techniques = {o["id"]: o for o in objects if o["type"] == "attack-pattern" and _active(o)}
    mitigations, detections, parents = defaultdict(list), defaultdict(list), {}
    for relation in objects:
        if relation["type"] != "relationship" or not _active(relation):
            continue
        source, target = by_id.get(relation["source_ref"]), by_id.get(relation["target_ref"])
        if not source or not target or not _active(source) or target["id"] not in techniques:
            continue
        kind = relation["relationship_type"]
        if kind == "mitigates":
            mitigations[target["id"]].append((source, clean_stix(relation.get("description"))))
        elif kind == "detects":
            detections[target["id"]].append(source)
        elif kind == "subtechnique-of":
            parents[source["id"]] = target
    chunks = []

    def detection_lines(strategy):
        """Nom de la stratégie, puis une ligne par analyse : plateforme, comportement à repérer, journaux utiles."""
        lines = [f"{_attack_id(strategy)[0]} {strategy['name']}"]
        for reference in strategy.get("x_mitre_analytic_refs", []):
            analytic = by_id.get(reference)
            if not analytic or not _active(analytic):
                continue
            logs = list(dict.fromkeys(f"{log['name']} ({log['channel']})" if log.get("channel") else log["name"]
                                      for log in analytic.get("x_mitre_log_source_references", []) if log.get("name")))
            lines.append(f"{_attack_id(analytic)[0]} [{', '.join(analytic.get('x_mitre_platforms', [])) or 'any platform'}] "
                         f"{' '.join(clean_stix(analytic.get('description')).split())}"
                         + (f" Logs: {'; '.join(logs)}." if logs else ""))
        return lines

    def add(identifier, kind, section, text, url, **extra):
        for index, part in enumerate(pack(re.split(r"\n+", text))):
            if index:
                part = f"{section} ({kind}, continued)\n\n{part}"
            chunks.append({**meta, "id": f"{entry['id']}/{identifier}-{kind}-{index}", "type": kind,
                           "page": None, "section": section, "text": part, "attack_url": url, **extra})

    for stix_id, technique in techniques.items():
        attack_id, url = _attack_id(technique)
        if not attack_id:
            continue
        parent = parents.get(stix_id)
        parent_id = _attack_id(parent)[0] if parent else None
        name = f"{parent['name']}: {technique['name']}" if parent else technique["name"]
        phases = [tactics.get(p["phase_name"], p["phase_name"]) for p in technique.get("kill_chain_phases", [])]
        header = (f"{attack_id} {name}. Tactics: {', '.join(phases) or 'none'}. "
                  f"Platforms: {', '.join(technique.get('x_mitre_platforms', [])) or 'unspecified'}.")
        extra = {"attack_id": attack_id, "parent_id": parent_id, "tactics": phases}
        section = f"{attack_id} {name}"
        add(attack_id, "technique", section, f"{header}\n\n{clean_stix(technique.get('description'))}", url, **extra)
        lines = []
        for mitigation, how in sorted(mitigations.get(stix_id, []), key=lambda pair: _attack_id(pair[0])[0] or ""):
            lines.append(f"{_attack_id(mitigation)[0]} {mitigation['name']}: {how or clean_stix(mitigation.get('description'))}")
        if lines:
            add(attack_id, "mitigation", section, f"Mitigations for {attack_id} {name}:\n" + "\n".join(lines), url, **extra)
        strategies = [line for d in detections.get(stix_id, []) for line in detection_lines(d)]
        if strategies:
            add(attack_id, "detection", section, f"Detection strategies for {attack_id} {name}:\n" + "\n".join(strategies),
                url, **extra)
    for mitigation in objects:
        if mitigation["type"] == "course-of-action" and _active(mitigation):
            attack_id, url = _attack_id(mitigation)
            if attack_id and attack_id.startswith("M"):
                add(attack_id, "mitigation", f"{attack_id} {mitigation['name']}",
                    f"{attack_id} {mitigation['name']} (mitigation).\n\n{clean_stix(mitigation.get('description'))}",
                    url, attack_id=attack_id, parent_id=None, tactics=[])
    return chunks


# ---------------------------------------------------------------- orchestration

LOADERS = {".pdf": load_pdf, ".md": load_markdown, ".json": load_stix}


def ingest(data, root=None, output=None, only=None, force=False):
    """Ingère chaque source du manifeste ; ne refait le travail que si les fichiers ou INGEST_VERSION changent."""
    root, output = Path(root or corpus_dir()), Path(output or ingested_dir())
    report = {}
    for entry in data["sources"]:
        if only and entry["id"] not in only:
            continue
        files = [item for item in entry["files"] if item.get("role", "content") == "content"]
        state = {"ingest_version": INGEST_VERSION, "files": {item["path"]: item.get("sha256") for item in files}}
        folder = output / entry["id"]
        state_file = folder / "state.json"
        if not force and state_file.exists():
            previous = json.loads(state_file.read_text(encoding="utf-8"))
            if {k: previous.get(k) for k in state} == state:
                report[entry["id"]] = {"status": "up to date", **previous["counts"]}
                continue
        refused = [item["path"] for item in files
                   if not (root / item["path"]).exists() or manifest_entry(data, root, root / item["path"]) is not entry]
        if refused:
            report[entry["id"]] = {"status": "refused: missing or changed file", "files": refused}
            continue
        staging = output / f".{entry['id']}.tmp"
        shutil.rmtree(staging, ignore_errors=True)
        chunks, pdfs = [], sum(item["path"].lower().endswith(".pdf") for item in files)
        for item in files:
            loader = LOADERS.get(Path(item["path"]).suffix.lower())
            if loader is None:
                raise ValueError(f"Aucun chargeur pour {item['path']}")
            chunks.extend(loader(root / item["path"], entry, {**item, "several": pdfs > 1}, staging / "images"))
        repeated = [name for name, count in Counter(chunk["id"] for chunk in chunks).items() if count > 1]
        if repeated:
            raise ValueError(f"Identifiants de passage répétés dans {entry['id']} : {repeated[:3]}")
        staging.mkdir(parents=True, exist_ok=True)
        with open(staging / "chunks.jsonl", "w", encoding="utf-8") as out:
            for chunk in chunks:
                out.write(json.dumps(chunk, ensure_ascii=False) + "\n")
        counts = dict(Counter(chunk["type"] for chunk in chunks))
        content = hashlib.sha256((staging / "chunks.jsonl").read_bytes()).hexdigest()
        state.update(counts=counts, chunks_sha256=content)
        (staging / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
        shutil.rmtree(folder, ignore_errors=True)
        staging.rename(folder)
        report[entry["id"]] = {"status": "ingested", **counts}
    return report


def read_chunks(source_id, output=None):
    with open(Path(output or ingested_dir()) / source_id / "chunks.jsonl", encoding="utf-8") as source:
        return [json.loads(line) for line in source]


def main():
    parser = argparse.ArgumentParser(description="Découper les sources du manifeste en fragments indexables.")
    parser.add_argument("--only", nargs="+", metavar="ID")
    parser.add_argument("--force", action="store_true", help="refaire l’ingestion même si rien n’a changé")
    args = parser.parse_args()
    for source_id, result in ingest(load_manifest(), only=args.only, force=args.force).items():
        status = result.pop("status")
        print(f"{source_id:28} {status:14} {result}")


if __name__ == "__main__":
    main()
