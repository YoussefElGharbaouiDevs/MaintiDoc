"""Éléments d’interface partagés : médias servis dans la session, adresse Qdrant contrôlée."""
import base64
import html
import os
from urllib.parse import urlsplit

import streamlit as st


def qdrant_url():
    url = os.getenv("QDRANT_URL")
    if url and urlsplit(url).hostname not in {"localhost", "127.0.0.1", "::1"} and urlsplit(url).scheme != "https":
        raise ValueError("La connexion à un serveur Qdrant distant exige HTTPS.")
    return url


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
