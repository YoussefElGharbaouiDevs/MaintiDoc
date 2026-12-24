"""Source « corpus » : les documents de référence ingérés et indexés à l’avance (knowledge/hybrid.py)."""
import streamlit as st

from cybersecassist.knowledge.hybrid import CORPUS_COLLECTION, CorpusIndex
from cybersecassist.security.accounts import authorize
from cybersecassist.settings import data_dir, qdrant_url
from cybersecassist.web.media import protected_image

NOT_INDEXED = ("le corpus n’est pas encore indexé. Arrêter l’application, puis lancer "
               "« python -m cybersecassist.knowledge.hybrid sync » (voir README).")


@st.cache_resource
def get_index():
    return CorpusIndex(url=qdrant_url())


def label(record):
    """Titre, section et page : de quoi retrouver le passage dans le document d’origine."""
    page = f" · p. {record['page']}" if record.get("page") else ""
    section = record["section"].removeprefix(f"{record['title']} › ")
    return f"{record['title']} › {section}{page}"


class CorpusSource:
    context = ""

    def __init__(self, domain, actor, identity):
        self.actor, self.group, self.database = actor, identity.group, data_dir() / "maintenance.sqlite"
        with st.sidebar:
            self.limit = st.slider('Passages transmis au modèle', 3, 7, 5)
        self.signature = ("corpus", self.group, self.limit)

    def check(self, action="document.read"):
        # Le groupe est relu à chaque appel : un changement de droits s’applique tout de suite.
        self.group = authorize(self.database, self.actor, action).group

    def search(self, query, attempt, visual_query, photo, max_images, incident=False, focus="", exclude=()):
        self.check("document.search")
        index = get_index()
        if not index.db.collection_exists(CORPUS_COLLECTION):
            raise ValueError(NOT_INDEXED)
        return index.search(query, [self.group], limit=self.limit, attempt=attempt, visual_query=visual_query,
                            photo=photo, image_limit=max_images, incident=incident, focus=focus, exclude=exclude)

    def show(self, selection):
        self.check()
        with st.expander("Passages retenus", expanded=False):
            for record in selection["evidence"]:
                st.text(label(record))
                st.code(record["text"], language=None, wrap_lines=True)
                st.caption(f"{record['attribution']} · {record.get('attack_url') or record['source_url']}")
            for record in selection["images"]:
                protected_image(record["bytes"], label(record), 580)
