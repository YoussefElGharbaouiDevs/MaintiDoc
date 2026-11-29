"""MaintiDoc — assistant documentaire et service de maintenance de démonstration."""
import hashlib
import base64
import html
import io
import json
import os
import uuid
import threading
from urllib.parse import urlsplit
from functools import partial
from pathlib import Path

import pandas as pd
import streamlit as st
from langgraph.types import Command
from langsmith import tracing_context
from PIL import Image, ImageOps

from maintidoc.extraction import parse_pdf
from maintidoc.maintenance import EQUIPMENT, approve
from maintidoc.maintenance_client import call_tool
from maintidoc.manuals import bundled_manual, check_manual, list_manuals, read_manual, save_manual
from maintidoc.paths import BUNDLED_PDF, PROJECT_ROOT
from maintidoc.security import authorize, logout
from maintidoc.account_ui import account_management, login_screen
from maintidoc.retrieval import SearchIndex, revision_key
from maintidoc.workflow import LocalModel, build_graph

DATA_DIR = Path(os.getenv("MAINTIDOC_DATA_DIR", str(PROJECT_ROOT / "data"))).resolve()
os.environ.setdefault("HF_HOME", str(DATA_DIR / "huggingface"))
DATABASE = DATA_DIR / "maintenance.sqlite"
MANUALS = DATA_DIR / "manuals.sqlite"
cached_parse = st.cache_data(show_spinner="Extraction du PDF…")(parse_pdf)


@st.cache_resource
def get_index():
    url = os.getenv("QDRANT_URL")
    if url and urlsplit(url).hostname not in {"localhost", "127.0.0.1", "::1"} and urlsplit(url).scheme != "https":
        raise ValueError("La connexion à un serveur Qdrant distant exige HTTPS.")
    return SearchIndex(DATA_DIR / "qdrant", url=url)


@st.cache_resource
def generation_slot():
    return threading.BoundedSemaphore(1)


def protected_image(content, label, width):
    # Inline media stays in the authenticated Streamlit connection.
    encoded = base64.b64encode(content).decode("ascii")
    st.html(f'<img width="{width}" style="max-width:100%" alt="{html.escape(label, quote=True)}" '
            f'src="data:image/png;base64,{encoded}">')
    st.text(label)


def protected_download(label, content, name, mime):
    import streamlit.components.v1 as components
    encoded = base64.b64encode(content).decode("ascii")
    components.html(f'<a download="{html.escape(name, quote=True)}" href="data:{mime};base64,{encoded}">'
                    f'{html.escape(label)}</a>', height=32)


st.set_page_config(page_title="MaintiDoc | SAN", page_icon="🗂️", layout="wide")
page_title = "MaintiDoc · Assistant documentaire SAN"
page_caption = "Recherche documentaire, historique et tickets de démonstration."
if "actor" in st.session_state:
    try:
        identity = authorize(DATABASE, st.session_state.actor, "session")
    except PermissionError:
        st.session_state.clear()
if "actor" not in st.session_state:
    st.html("""
        <style>
        .st-key-login_fields { max-width: 26rem; margin-inline: auto; }
        .st-key-login_heading h1, .st-key-login_heading p { text-align: center; }
        </style>
    """)
    with st.container(key="login_heading"):
        st.title(page_title)
        st.caption(page_caption)
    with st.container(key="login_fields"):
        login_screen(DATABASE)
    st.stop()
st.title(page_title)
st.caption(page_caption)
actor = st.session_state.actor
can_import = identity.role == "technicien"
can_read_maintenance = identity.group == "san"
can_ticket = can_import and can_read_maintenance
tool = partial(call_tool, DATABASE, st.session_state.actor)

with st.sidebar:
    st.text(f"{identity.login} · {identity.role} · groupe {identity.group}")
    if st.button("Se déconnecter"):
        logout(DATABASE, actor)
        st.session_state.clear()
        st.rerun()
    account_management(DATABASE, actor)
    st.header('Configuration')
    ocr = st.checkbox('OCR local des scans et figures (Tesseract)')
    model_name = os.getenv('MAINTIDOC_MODEL', 'qwen2.5vl:3b')
    st.text(f"Modèle local : {model_name}")
    ctx = st.select_slider('Contexte (tokens)', options=[2048, 4096, 8192], value=8192)
    max_images = st.slider('Images transmises au VLM', 0, 2, 1)
    top_pages = st.slider('Pages retenues après fusion', 1, 5, 3)
    st.caption('Embeddings calculés sur CPU pour limiter la pression mémoire sur le GPU.')
    if st.button('Tester Ollama'):
        try:
            from ollama import Client
            models = Client(host='http://127.0.0.1:11434').list()
            names = [m.model for m in models.models]
            if model_name in names:
                st.success('Modèle disponible localement')
            else:
                st.warning(f'Modèle non installé : {model_name}. Installer avec : ollama pull {model_name}')
        except Exception as ex:
            st.error(f'Ollama inaccessible : {ex}')

upload = st.file_uploader('Importer un manuel PDF', type=['pdf']) if can_import else None
archived = list_manuals(MANUALS, actor)
saved = None
if archived and upload is None:
    saved = st.selectbox("Manuel à consulter", ([None] if can_read_maintenance else []) + archived,
                         format_func=lambda item: f"{item[0]} · {item[1][:10]}" if item else "Manuel de démonstration")
if upload is not None:
    if upload.size > 25 * 1024**2:
        st.error("Le PDF dépasse 25 Mio.")
        st.stop()
    pdf_data, pdf_name = upload.getvalue(), upload.name
    save_manual(MANUALS, actor, pdf_name, hashlib.sha256(pdf_data).hexdigest(), pdf_data)
elif saved:
    pdf_name, digest = saved
    pdf_data = read_manual(MANUALS, actor, pdf_name, digest)
elif can_read_maintenance and BUNDLED_PDF.exists():
    pdf_data, pdf_name = bundled_manual(MANUALS, actor)
    st.info(f'Manuel de démonstration chargé : {pdf_name}')
else:
    st.info('Aucun manuel disponible pour ce groupe. Un technicien peut en importer un.')
    st.stop()

pdf_hash = hashlib.sha256(pdf_data).hexdigest()
try:
    texts, tables, images = cached_parse(pdf_data, pdf_name, ocr)
except (RuntimeError, ValueError) as exc:
    st.error(f"Extraction du manuel impossible : {exc}")
    st.stop()
check_manual(MANUALS, actor, pdf_name, pdf_hash)
with st.expander('Inventaire des éléments extraits', expanded=False):
    a,b,c = st.columns(3)
    a.metric('Pages avec texte', len({x['page'] for x in texts})); b.metric('Tableaux', len(tables)); c.metric('Images intégrées', len(images))
    st.dataframe(pd.DataFrame([{'page': x['page'], 'id': x['id'], 'type': x['type']} for x in [*texts,*tables,*images]]), hide_index=True)
    if images:
        img_sel = st.selectbox('Examiner une image extraite', list(range(len(images))), format_func=lambda i: f"{images[i]['id']} · page {images[i]['page']}")
        protected_image(images[img_sel]['bytes'], images[img_sel]['id'], 650)

col1, col2 = st.columns([3,2])
with col1:
    question = st.text_area('Question du technicien', value='Que signifie le voyant orange sur le SAN-LAB 2000 ?', height=95, max_chars=2000)
with col2:
    visual_query = st.text_input('Précision visuelle facultative', placeholder='Voyant orange sur la façade', max_chars=500)
    st.caption('CLIP utilise la question si ce champ est vide.')

photo_upload = st.file_uploader("Photo du technicien", type=["jpg", "jpeg", "png", "webp"])
photo = None
if photo_upload:
    try:
        if photo_upload.size > 8 * 1024**2:
            raise ValueError("La photo dépasse 8 Mio.")
        with Image.open(photo_upload) as source:
            if source.width * source.height > 24_000_000:
                raise ValueError("La photo dépasse 24 mégapixels.")
            im = ImageOps.exif_transpose(source).convert("RGB")
            im.thumbnail((1400, 1400))
            buf = io.BytesIO()
            im.save(buf, "JPEG", quality=88)
            photo = buf.getvalue()
    except (OSError, ValueError, Image.DecompressionBombError) as exc:
        st.error(f"Photo illisible : {exc}")
        st.stop()

with st.expander(f"Service de maintenance · {EQUIPMENT}"):
    for name, label in [("get_equipment_history", "Consulter l’historique"),
                        ("get_open_tickets", "Voir les tickets ouverts")]:
        if st.button(label, disabled=not can_read_maintenance):
            try:
                result = tool(name, {"equipment_id": EQUIPMENT})
                rows = result.get("interventions", result.get("tickets", []))
                if rows:
                    st.dataframe(rows, hide_index=True)
                else:
                    st.info("Aucun ticket ouvert.")
            except Exception as exc:
                st.error(f"Service MCP indisponible : {exc}")

reads = []
if st.checkbox("Consulter l’historique dans cette réponse", disabled=not can_read_maintenance):
    reads.append("get_equipment_history")
if st.checkbox("Consulter les tickets ouverts dans cette réponse", disabled=not can_read_maintenance):
    reads.append("get_open_tickets")
want_ticket = st.checkbox("Préparer un ticket pour le SAN-LAB-2000 après vérification", disabled=not can_ticket)
version = revision_key(pdf_name, pdf_hash, ocr, identity.group)
signature = (version, question.strip(), visual_query, hashlib.sha256(photo or b"").hexdigest(),
             top_pages, max_images, model_name, ctx, tuple(reads), want_ticket)
if signature != st.session_state.get("signature"):
    for key in ("preview", "run", "result", "approval_token"):
        st.session_state.pop(key, None)
    st.session_state.signature = signature


def search(query, attempt):
    check_manual(MANUALS, actor, pdf_name, pdf_hash, "document.search")
    index = get_index()
    index.ensure(version, texts, tables, images)
    return index.search(version, query, visual_query, photo, images, top_pages, max_images, attempt)


if st.button("Indexer et rechercher", disabled=not question.strip()):
    try:
        authorize(DATABASE, actor, "search.request")
        with st.spinner("Indexation et sélection des preuves…"):
            st.session_state.preview = search(question, 1)
    except Exception as exc:
        st.error(f"Recherche indisponible : {exc}")

if st.button("Générer la réponse sourcée", type="primary", disabled=not question.strip()):
    try:
        for key in ("run", "result", "approval_token"):
            st.session_state.pop(key, None)
        preview = st.session_state.get("preview")
        def verify_access():
            check_manual(MANUALS, actor, pdf_name, pdf_hash)

        graph = build_graph(lambda q, n: preview if preview is not None and n == 1 else search(q, n),
                            LocalModel(model_name, ctx, photo, verify_access), tool,
                            allow_reads=can_read_maintenance, allow_ticket=can_ticket)
        config = {"configurable": {"thread_id": uuid.uuid4().hex}}
        with st.spinner("Recherche, consultation et vérification…"):
            cover = " ".join(r["text"] for r in texts if r["page"] == 1)
            slot = generation_slot()
            if not slot.acquire(blocking=False):
                raise ValueError("Une génération est déjà en cours. Réessayez dans un instant.")
            try:
                authorize(DATABASE, actor, "generation")
                with tracing_context(enabled=False):
                    result = graph.invoke({"question": question, "reads": reads, "want_ticket": want_ticket,
                                           "has_photo": bool(photo), "equipment_context": cover}, config)
            finally:
                slot.release()
        st.session_state.run = (graph, config)
        st.session_state.result = result
    except Exception as exc:
        st.error(f"Traitement interrompu : {exc}")

result = st.session_state.get("result", {})
selection = result.get("search", st.session_state.get("preview"))
if selection:
    check_manual(MANUALS, actor, pdf_name, pdf_hash)
    with st.expander("Pages et preuves retenues", expanded=True):
        protected_download("Ouvrir le PDF source", pdf_data, pdf_name, "application/pdf")
        st.dataframe(selection["pages"], hide_index=True)
        for record in selection["evidence"]:
            st.text(f"{record['document']} · p. {record['page']} · {record['id']}")
            if "text" in record:
                st.code(record["text"])
        for record in selection["images"]:
            protected_image(record["bytes"], record.get("figure", record["id"]), 580)
if result:
    answer = result["answer"]
    st.subheader("Réponse")
    st.text(answer["answer"])
    st.caption(" · ".join(answer["citations"]))
    for note in answer["uncertainties"]:
        st.text(note)
    st.text(f"Recherche(s) : {result['attempt']} · Vérification : {result['reason']}")
    if answer["status"] == "needs_clarification":
        st.info("Complétez la question ou la photo ci-dessus puis relancez la recherche.")
    for record in result.get("records", []):
        with st.expander(record["id"]):
            st.json(json.loads(record["text"]))
    protected_download("Télécharger la réponse JSON", json.dumps(answer, ensure_ascii=False, indent=2).encode(),
                       "maintidoc-reponse.json", "application/json")
    if result.get("__interrupt__"):
        draft = result["draft"]
        st.subheader("Brouillon à approuver")
        st.json(draft)
        confirmed = st.button("Approuver ce contenu exact et créer le ticket")
        cancelled = st.button("Annuler le brouillon")
        if confirmed or cancelled:
            graph, config = st.session_state.run
            try:
                token = False
                if confirmed:
                    if "approval_token" not in st.session_state:
                        st.session_state.approval_token = approve(DATABASE, st.session_state.actor, draft)
                    token = st.session_state.approval_token
                with tracing_context(enabled=False):
                    st.session_state.result = graph.invoke(Command(resume=token), config)
                st.rerun()
            except Exception as exc:
                st.error(f"Confirmation interrompue : {exc}")
    if result.get("ticket"):
        ticket = result["ticket"]
        if ticket["status"] == "open":
            st.success(f"Ticket ouvert : {ticket['ticket_id']}")
        else:
            st.info("Brouillon annulé.")


