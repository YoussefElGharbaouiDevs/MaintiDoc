"""Source « manuel » : un PDF fourni avec le domaine ou importé par un analyste, indexé à la volée."""
import hashlib

import pandas as pd
import streamlit as st

from cybersecassist.knowledge.extraction import parse_pdf
from cybersecassist.knowledge.retrieval import SearchIndex, revision_key
from cybersecassist.knowledge.sources import bundled_manual, check_manual, list_manuals, read_manual, save_manual
from cybersecassist.security.accounts import ANALYST
from cybersecassist.settings import data_dir, qdrant_url
from cybersecassist.web.media import protected_download, protected_image

cached_parse = st.cache_data(show_spinner="Extraction du PDF…")(parse_pdf)


@st.cache_resource
def get_index():
    return SearchIndex(data_dir() / "qdrant", url=qdrant_url())


class ManualSource:
    """Choisit et extrait le manuel actif ; arrête la page si aucun n’est disponible."""

    def __init__(self, domain, actor, identity):
        self.actor, self.archive = actor, data_dir() / "manuals.sqlite"
        with st.sidebar:
            ocr = st.checkbox('OCR local des scans et figures (Tesseract)')
            self.top_pages = st.slider('Pages retenues après fusion', 1, 5, 3)
        self._choose(domain, identity)
        self.digest = hashlib.sha256(self.data).hexdigest()
        try:
            self.texts, self.tables, self.images = cached_parse(self.data, self.name, ocr)
        except (RuntimeError, ValueError) as exc:
            st.error(f"Extraction du manuel impossible : {exc}")
            st.stop()
        self.check()
        self._inventory()
        self.version = revision_key(self.name, self.digest, ocr, identity.group)
        self.signature = (self.version, self.top_pages)
        self.context = " ".join(r["text"] for r in self.texts if r["page"] == 1)

    def _choose(self, domain, identity):
        corpus, actor = domain.corpus, self.actor
        upload = st.file_uploader('Importer un manuel PDF', type=['pdf']) if identity.role == ANALYST else None
        archived = list_manuals(self.archive, actor)
        saved = None
        if archived and upload is None:
            saved = st.selectbox("Manuel à consulter", ([None] if identity.group == corpus.group else []) + archived,
                                 format_func=lambda item: f"{item[0]} · {item[1][:10]}" if item else "Manuel de démonstration")
        if upload is not None:
            if upload.size > 25 * 1024**2:
                st.error("Le PDF dépasse 25 Mio.")
                st.stop()
            self.data, self.name = upload.getvalue(), upload.name
            save_manual(self.archive, actor, self.name, hashlib.sha256(self.data).hexdigest(), self.data)
        elif saved:
            self.name, digest = saved
            self.data = read_manual(self.archive, actor, self.name, digest)
        elif identity.group == corpus.group and corpus.path.exists():
            self.data, self.name = bundled_manual(self.archive, actor)
            st.info(f'Manuel de démonstration chargé : {self.name}')
        else:
            st.info(f'Aucun manuel disponible pour ce groupe. Un compte {ANALYST} peut en importer un.')
            st.stop()

    def _inventory(self):
        with st.expander('Inventaire des éléments extraits', expanded=False):
            a, b, c = st.columns(3)
            a.metric('Pages avec texte', len({x['page'] for x in self.texts}))
            b.metric('Tableaux', len(self.tables))
            c.metric('Images intégrées', len(self.images))
            st.dataframe(pd.DataFrame([{'page': x['page'], 'id': x['id'], 'type': x['type']}
                                       for x in [*self.texts, *self.tables, *self.images]]), hide_index=True)
            if self.images:
                chosen = st.selectbox('Examiner une image extraite', list(range(len(self.images))),
                                      format_func=lambda i: f"{self.images[i]['id']} · page {self.images[i]['page']}")
                protected_image(self.images[chosen]['bytes'], self.images[chosen]['id'], 650)

    def check(self, action="document.read"):
        check_manual(self.archive, self.actor, self.name, self.digest, action)

    def search(self, query, attempt, visual_query, photo, max_images, exclude=()):
        self.check("document.search")
        index = get_index()
        index.ensure(self.version, self.texts, self.tables, self.images)
        return index.search(self.version, query, visual_query, photo, self.images, self.top_pages, max_images, attempt,
                            exclude=exclude)

    def show(self, selection):
        self.check()
        with st.expander("Pages et preuves retenues", expanded=True):
            protected_download("Ouvrir le PDF source", self.data, self.name, "application/pdf")
            st.dataframe(selection["pages"], hide_index=True)
            for record in selection["evidence"]:
                st.text(f"{record['document']} · p. {record['page']} · {record['id']}")
                if "text" in record:
                    st.code(record["text"])
            for record in selection["images"]:
                protected_image(record["bytes"], record.get("figure", record["id"]), 580)
