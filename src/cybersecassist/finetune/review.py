"""Page de relecture du jeu de données du reranker (conception §12).

Lancer : python -m streamlit run src/cybersecassist/finetune/review.py
Toutes les questions de validation et de test sont relues, ainsi qu’un triplet d’entraînement sur cinq.
Chaque décision est ajoutée à reviews.jsonl avec le nom du relecteur.
"""
import os
from collections import Counter
from pathlib import Path

import streamlit as st

from cybersecassist.finetune.dataset import (dataset_dir, latest_reviews, needs_review, read_jsonl,
                                             record_review)

st.set_page_config(page_title="Relecture du reranker", layout="wide")
folder = Path(os.getenv("CYBERSEC_REVIEW_DIR") or dataset_dir())
triplets = [t for t in read_jsonl(folder / "triplets.jsonl") if needs_review(t)]
if not triplets:
    st.error(f"Aucun triplet à relire dans {folder}. Lancer d’abord : python -m cybersecassist.finetune.dataset build")
    st.stop()

reviews = latest_reviews(folder)
reviewer = st.sidebar.text_input("Relecteur", key="reviewer")
counts = Counter((t["split"], t["id"] in reviews) for t in triplets)
for split in ("test", "validation", "train"):
    total = counts[(split, True)] + counts[(split, False)]
    st.sidebar.progress(counts[(split, True)] / total if total else 1.0,
                        text=f"{split} : {counts[(split, True)]} / {total}")
only_pending = st.sidebar.toggle("Seulement les triplets non relus", value=True)
queue = [t for t in triplets if not (only_pending and t["id"] in reviews)]
# Test et validation d’abord : ce sont eux qui décident du résultat.
# Les triplets passés reviennent à la fin de la file.
skipped = st.session_state.setdefault("skipped", [])
queue.sort(key=lambda t: (skipped.index(t["id"]) + 1 if t["id"] in skipped else 0,
                          {"test": 0, "validation": 1, "train": 2}[t["split"]], t["id"]))
if not queue:
    st.success("Relecture terminée.")
    st.stop()

position = st.sidebar.number_input("Position", min_value=1, max_value=len(queue), value=1) - 1
item = queue[position]
previous = reviews.get(item["id"])
st.caption(f"{item['split']} · {item['language']} · {item['source_id']} · {item['id']}"
           + (f" · déjà relu : {previous['decision']} par {previous['reviewer']}" if previous else ""))
query = st.text_area("Question (corriger si besoin)", value=(previous or {}).get("query") or item["query"])

st.markdown("**Passage attendu** : doit répondre à la question.")
st.info(item["positive"]["text"])
st.markdown("**Négatifs** : ne doivent pas répondre. Cocher ceux qui répondent aussi.")
also = set()
for negative in item["negatives"]:
    with st.container(border=True):
        if st.checkbox(f"Répond aussi ({negative['kind']})", key=f"{item['id']}|{negative['id']}",
                       value=negative["id"] in (previous or {}).get("also_correct", [])):
            also.add(negative["id"])
        st.write(negative["text"])

reason = st.selectbox("Motif en cas de rejet", ["", "le passage ne répond pas à la question", "question peu claire",
                                                  "question trop générale", "autre"])
left, middle, right = st.columns(3)
decision = None
if left.button("Accepter", type="primary", use_container_width=True):
    decision = "fix" if query.strip() != item["query"] else "accept"
if middle.button("Rejeter", use_container_width=True):
    decision = "reject"
if right.button("Passer", use_container_width=True):
    if item["id"] in skipped:
        skipped.remove(item["id"])
    skipped.append(item["id"])
    st.rerun()
if decision:
    if not reviewer.strip():
        st.error("Saisir le nom du relecteur dans la barre latérale.")
    elif decision == "reject" and not reason:
        st.error("Choisir un motif de rejet.")
    else:
        record_review(folder, item["id"], decision, reviewer, query.strip(), also, reason)
        st.rerun()
