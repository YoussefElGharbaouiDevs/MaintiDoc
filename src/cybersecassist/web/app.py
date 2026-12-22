"""Interface Streamlit du domaine actif : recherche sourcée, outils MCP et tickets si le domaine en définit."""
import hashlib
import io
import json
import os
import threading
import uuid
from functools import partial

import streamlit as st
from langgraph.types import Command
from langsmith import tracing_context
from PIL import Image, ImageOps

from cybersecassist.agent.graph import build_graph
from cybersecassist.agent.model import LocalModel
from cybersecassist.domain import load_domain
from cybersecassist.security.accounts import ANALYST, authorize, logout
from cybersecassist.services.maintenance.client import call_tool
from cybersecassist.services.maintenance.store import approve
from cybersecassist.settings import BASE_RERANKER, data_dir, model_name as configured_model, ollama_host, reranker_label
from cybersecassist.web.accounts_ui import account_management, login_screen
from cybersecassist.web.corpus_source import CorpusSource, label as passage_label
from cybersecassist.web.manual_source import ManualSource
from cybersecassist.web.media import protected_download

DOMAIN = load_domain()
SERVICE = DOMAIN.service
DATA_DIR = data_dir()
os.environ.setdefault("HF_HOME", str(DATA_DIR / "huggingface"))
DATABASE = DATA_DIR / "maintenance.sqlite"


@st.cache_resource
def generation_slot():
    return threading.BoundedSemaphore(1)


st.set_page_config(page_title=DOMAIN.page_title, page_icon="🗂️", layout="wide")
page_title = DOMAIN.title
page_caption = DOMAIN.caption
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
can_read_maintenance = bool(SERVICE) and identity.group == SERVICE.group
can_ticket = identity.role == ANALYST and can_read_maintenance
tool = partial(call_tool, DATABASE, st.session_state.actor)

with st.sidebar:
    st.text(f"{identity.login} · {identity.role} · groupe {identity.group}")
    if st.button("Se déconnecter"):
        logout(DATABASE, actor)
        st.session_state.clear()
        st.rerun()
    account_management(DATABASE, actor)
    st.header('Configuration')
    model_name = configured_model()
    st.text(f"Modèle local : {model_name}")
    st.text(f"Reranker : {reranker_label()}")
    if not DOMAIN.corpus and reranker_label() == BASE_RERANKER:
        st.warning("Reranker affiné absent de data/models : le modèle d’origine est utilisé.")
    # Corpus : un contexte plus court tronquerait les passages sans avertir.
    ctx = st.select_slider('Contexte (tokens)', options=[2048, 4096, 8192], value=8192) if DOMAIN.corpus else 8192
    max_images = st.slider('Images transmises au VLM', 0, 2, 1)
    st.caption('Embeddings calculés sur CPU pour limiter la pression mémoire sur le GPU.')
    if st.button('Tester Ollama'):
        try:
            from ollama import Client
            models = Client(host=ollama_host()).list()
            names = [m.model for m in models.models]
            if model_name in names:
                st.success('Modèle disponible localement')
            else:
                st.warning(f'Modèle non installé : {model_name}. Installer avec : ollama pull {model_name}')
        except Exception as ex:
            st.error(f'Ollama inaccessible : {ex}')

source = (ManualSource if DOMAIN.corpus else CorpusSource)(DOMAIN, actor, identity)

if DOMAIN.ui.visual_placeholder:
    col1, col2 = st.columns([3,2])
    with col2:
        visual_query = st.text_input('Précision visuelle facultative', placeholder=DOMAIN.ui.visual_placeholder, max_chars=500)
        st.caption('CLIP utilise la question si ce champ est vide.')
else:
    col1, visual_query = st.container(), ""
with col1:
    question = st.text_area(DOMAIN.ui.question_label, value=DOMAIN.ui.default_question, height=95, max_chars=2000)

photo_upload = st.file_uploader(DOMAIN.ui.photo_label, type=["jpg", "jpeg", "png", "webp"])
photo = None
if photo_upload:
    try:
        if photo_upload.size > 8 * 1024**2:
            raise ValueError("La photo dépasse 8 Mio.")
        with Image.open(photo_upload) as opened:
            if opened.width * opened.height > 24_000_000:
                raise ValueError("La photo dépasse 24 mégapixels.")
            im = ImageOps.exif_transpose(opened).convert("RGB")
            im.thumbnail((1400, 1400))
            buf = io.BytesIO()
            im.save(buf, "JPEG", quality=88)
            photo = buf.getvalue()
    except (OSError, ValueError, Image.DecompressionBombError) as exc:
        st.error(f"Photo illisible : {exc}")
        st.stop()

reads, want_ticket = [], False
if SERVICE:
    with st.expander(f"{SERVICE.label} · {SERVICE.target}"):
        for name, label in SERVICE.reads.items():
            if st.button(label, disabled=not can_read_maintenance):
                try:
                    result = tool(name, SERVICE.arguments)
                    rows = result.get("interventions", result.get("tickets", []))
                    if rows:
                        st.dataframe(rows, hide_index=True)
                    else:
                        st.info("Aucun ticket ouvert.")
                except Exception as exc:
                    st.error(f"Service MCP indisponible : {exc}")

    reads = [name for name, label in SERVICE.reads.items()
             if st.checkbox(f"{label} dans cette réponse", disabled=not can_read_maintenance)]
    want_ticket = st.checkbox(f"Préparer un ticket pour {SERVICE.target} après vérification", disabled=not can_ticket)
signature = (source.signature, question.strip(), visual_query, hashlib.sha256(photo or b"").hexdigest(),
             max_images, model_name, ctx, tuple(reads), want_ticket)
if signature != st.session_state.get("signature"):
    for key in ("preview", "preview_incident", "run", "result", "approval_token"):
        st.session_state.pop(key, None)
    st.session_state.signature = signature


def search(query, attempt, **options):
    return source.search(query, attempt, visual_query, photo, max_images, **options)


if st.button("Rechercher sans générer", disabled=not question.strip()):
    try:
        authorize(DATABASE, actor, "search.request")
        with st.spinner("Recherche et sélection des preuves…"):
            incident = False
            if DOMAIN.prompts.intent:
                try:  # Même détection que la réponse, pour montrer les mêmes passages.
                    incident = LocalModel(model_name, ctx, None, source.check).intent(question).incident
                except PermissionError:
                    raise
                except Exception:
                    st.caption("Modèle local indisponible : recherche générale, sans détection d’incident.")
                    incident = None
            st.session_state.preview = search(question, 1, **({"incident": True} if incident else {}))
            st.session_state.preview_incident = incident
        if photo and DOMAIN.prompts.visual_analysis:
            st.caption("La capture est lue seulement lors de la génération : les passages peuvent alors changer.")
    except Exception as exc:
        st.error(f"Recherche indisponible : {exc}")

if st.button("Générer la réponse sourcée", type="primary", disabled=not question.strip()):
    try:
        for key in ("run", "result", "approval_token"):
            st.session_state.pop(key, None)
        preview, known = st.session_state.get("preview"), st.session_state.get("preview_incident")

        def graph_search(query, attempt, **options):
            # L’aperçu sert de premier essai s’il répond à la même recherche.
            same = query == question and bool(options.get("incident")) == bool(known)
            return preview if preview is not None and attempt == 1 and same else search(query, attempt, **options)

        graph = build_graph(graph_search, LocalModel(model_name, ctx, photo, source.check), tool,
                            allow_reads=can_read_maintenance, allow_ticket=can_ticket)
        config = {"configurable": {"thread_id": uuid.uuid4().hex}}
        with st.spinner("Recherche, consultation et vérification…"):
            slot = generation_slot()
            if not slot.acquire(blocking=False):
                raise ValueError("Une génération est déjà en cours. Réessayez dans un instant.")
            try:
                authorize(DATABASE, actor, "generation")
                with tracing_context(enabled=False):
                    result = graph.invoke({"question": question, "reads": reads, "want_ticket": want_ticket,
                                           "has_photo": bool(photo), "document_context": source.context,
                                           **({} if known is None or photo else {"incident": known})}, config)
            finally:
                slot.release()
        st.session_state.run = (graph, config)
        st.session_state.result = result
    except Exception as exc:
        st.error(f"Traitement interrompu : {exc}")

result = st.session_state.get("result", {})
selection = result.get("search", st.session_state.get("preview"))
if selection and DOMAIN.corpus:
    source.show(selection)
if result:
    answer = result["answer"]
    st.subheader("Réponse")
    if result.get("incident"):
        st.info("Incident reconnu : la réponse s’appuie d’abord sur les procédures. Prévenez aussi l’équipe sécurité.")
    if (result.get("observation") or {}).get("summary"):
        st.caption("Lecture de la capture, à confirmer :")
        st.text(result["observation"]["summary"])
    st.text(answer["answer"])
    if DOMAIN.corpus:
        st.caption(" · ".join(answer["citations"]))
    else:
        cited = [r for r in selection["evidence"] + selection["images"] if r["id"] in answer["citations"]]
        for number, record in enumerate(cited, 1):
            st.text(f"[{number}] {passage_label(record)}")
    for note in answer["uncertainties"]:
        st.text(note)
    st.text(f"Recherche(s) : {result['attempt']} · Vérification : {result['reason']}")
    if result.get("versions"):
        st.caption("Versions : " + " · ".join(f"{k} {v}" for k, v in result["versions"].items()))
    if answer["status"] == "needs_clarification":
        st.info("Complétez la question ou la photo ci-dessus puis relancez la recherche.")
    if not DOMAIN.corpus:
        st.caption("Conseil produit par un modèle d’IA à partir de guides publics : à faire valider par l’équipe sécurité "
                   "avant toute action importante.")
    for record in result.get("records", []):
        with st.expander(record["id"]):
            st.json(json.loads(record["text"]))
    protected_download("Télécharger la réponse JSON", json.dumps(answer, ensure_ascii=False, indent=2).encode(),
                       "cybersecassist-reponse.json", "application/json")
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
if selection and not DOMAIN.corpus:
    source.show(selection)
