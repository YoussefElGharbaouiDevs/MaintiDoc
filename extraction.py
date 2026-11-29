import hashlib
import io
import re
from pathlib import Path

import pymupdf
from PIL import Image


def parse_pdf(data: bytes, source: str, ocr: bool = False, language: str = "fra+eng"):
    doc = pymupdf.open(stream=data, filetype='pdf')
    data_path = Path(__file__).resolve().parent / "data" / "tessdata"
    tessdata = str(data_path) if all((data_path / f"{lang}.traineddata").is_file()
                                     for lang in language.split("+")) else None
    digest = hashlib.sha256(data).hexdigest()
    texts, tables, images = [], [], []
    for page_index, page in enumerate(doc):
        p = page_index + 1
        text = page.get_text('text', sort=True).strip()
        if ocr and (page.get_images() or len(text) < 40):
            try:
                ocr_page = page.get_textpage_ocr(language=language, dpi=200, full=True, tessdata=tessdata)
                recognized = page.get_text("text", textpage=ocr_page, sort=True).strip()
            except (RuntimeError, ValueError) as exc:
                raise ValueError(f"OCR page {p} : vérifiez Tesseract et TESSDATA_PREFIX ({language}).") from exc
            if recognized and recognized != text:
                texts.append({"id": f"P{p:02d}-OCR", "page": p, "type": "ocr", "text": recognized,
                              "document": source, "sha": digest})
        if text:
            texts.append({'id': f'P{p:02d}-TEXT', 'page': p, 'type': 'texte', 'text': text,
                          'document': source, 'sha': digest})
        try:
            found = page.find_tables()
            for j, table in enumerate(found.tables, 1):
                rows = table.extract()
                clean = [[str(v or '').strip() for v in row] for row in rows]
                if not clean:
                    continue
                record = {'id': f'P{p:02d}-TAB{j:02d}', 'page': p, 'type': 'tableau',
                          'text': '\n'.join(' | '.join(r) for r in clean), 'rows': clean,
                          'document': source, 'sha': digest}
                tables.append(record)
        except Exception:
            pass  # Certains PDF ne se prêtent pas au détecteur de tableaux.
        seen = set()
        page_images = []
        for j, info in enumerate(page.get_images(full=True), 1):
            xref = info[0]
            if xref in seen:
                continue
            seen.add(xref)
            try:
                item = doc.extract_image(xref)
                im = Image.open(io.BytesIO(item['image'])).convert('RGB')
                if im.width < 120 or im.height < 85:
                    continue
                buffer = io.BytesIO()
                im.save(buffer, format='PNG')
                img_bytes = buffer.getvalue()
                page_images.append({'id': f'P{p:02d}-IMG{j:02d}', 'page': p, 'type': 'image',
                               'bytes': img_bytes, 'width': im.width, 'height': im.height,
                               'document': source, 'sha': digest})
            except Exception:
                continue
        captions = re.findall(r"^\s*(FIG-\d+)\s*:\s*([^\n]+)", text, re.MULTILINE)
        if len(page_images) == len(captions) == 1:
            label, caption = captions[0]
            page_images[0]["figure"] = label
            page_images[0]["text"] = f"{label} : {caption.strip()}"
        images.extend(page_images)
    doc.close()
    return texts, tables, images
