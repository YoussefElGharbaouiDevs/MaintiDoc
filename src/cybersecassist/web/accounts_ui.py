import streamlit as st

from cybersecassist.security import signup
from cybersecassist.domain import load_domain
from cybersecassist.security.accounts import ANALYST, ROLES, login_user


def _local_installation():
    return st.get_option("server.address") in {"127.0.0.1", "::1"} and st.context.ip_address is None


def _setup_proof(path, key):
    target = signup.prepare_setup_file(path)
    if target is None:
        return None
    st.caption("Pour activer la gestion des comptes sur ce PC, sélectionnez ce fichier dans le sélecteur :")
    st.code(str(target), language=None)
    upload = st.file_uploader("Fichier d’activation", type=["txt"], key=key)
    if upload is None:
        return None
    return upload.getvalue() if upload.size <= 128 else b""


def login_screen(path):
    sign_in, sign_up = st.tabs(["Connexion", "Créer un compte"])
    with sign_in, st.form("connexion", clear_on_submit=True):
        login = st.text_input("Identifiant", max_chars=64)
        password = st.text_input("Mot de passe", type="password", max_chars=256)
        if st.form_submit_button("Se connecter"):
            try:
                st.session_state.actor = login_user(path, login, password)
                st.rerun()
            except PermissionError as exc:
                st.error(str(exc))

    with sign_up:
        local = _local_installation()
        stage = signup.installation(path)
        proof = None
        if stage == "new" and local:
            st.caption(f"Ce premier compte pourra gérer les inscriptions et travailler comme {ANALYST} "
                       f"du groupe {load_domain().default_group}.")
        elif stage == "existing" and local:
            st.caption("Un compte existe déjà sur ce PC. Demandez un accès ou activez la gestion des inscriptions.")
            with st.expander("Configurer le premier administrateur"):
                proof = _setup_proof(path, "signup_setup")
        else:
            st.caption("Après votre inscription, un administrateur vous attribuera un rôle et un groupe.")
            if stage != "configured":
                st.warning("Aucun administrateur n’existe encore. Sur le serveur, lancer : python -m "
                           "cybersecassist.security.accounts <identifiant> --role analyst "
                           f"--groupe {load_domain().default_group} --admin")
        with st.form("inscription", clear_on_submit=True):
            name = st.text_input("Identifiant souhaité", max_chars=64)
            password = st.text_input("Choisir un mot de passe", type="password", max_chars=256,
                                     help="Utilisez au moins 12 caractères.")
            confirmation = st.text_input("Confirmer le mot de passe", type="password", max_chars=256)
            if st.form_submit_button("Créer mon compte"):
                try:
                    if password != confirmation:
                        raise ValueError("Les deux mots de passe doivent être identiques.")
                    if signup.register(path, name, password, local_setup=local, proof=proof):
                        st.session_state.actor = login_user(path, name, password)
                        st.rerun()
                    st.success("Demande envoyée. Vous pourrez vous connecter dès que votre accès sera approuvé.")
                except (ValueError, PermissionError) as exc:
                    st.error(str(exc))


def account_management(path, token):
    pending = signup.pending_requests(path, token)
    if pending is None:
        if _local_installation() and signup.installation(path) == "existing":
            with st.expander("Activer la gestion des comptes"):
                proof = _setup_proof(path, "existing_setup")
                if st.button("Activer sur mon compte", disabled=proof is None):
                    try:
                        signup.claim_existing(path, token, proof)
                        st.rerun()
                    except PermissionError as exc:
                        st.error(str(exc))
        return
    with st.expander(f"Inscriptions en attente ({len(pending)})"):
        if not pending:
            st.caption("Aucune demande à traiter.")
            if st.button("Actualiser les demandes"):
                st.rerun()
            return
        requests = {r["id"]: r["login"] for r in pending}
        selected = st.selectbox("Demande de", list(requests), format_func=requests.get)
        with st.form(f"inscription_{selected}"):
            role = st.selectbox("Rôle à attribuer", ROLES)
            group = st.text_input("Groupe à attribuer", value=load_domain().default_group, max_chars=64)
            accept = st.form_submit_button("Approuver l’inscription")
            reject = st.form_submit_button("Refuser l’inscription")
            if accept or reject:
                try:
                    signup.decide(path, token, selected, accept=accept, role=role, group=group)
                    st.rerun()
                except (ValueError, PermissionError) as exc:
                    st.error(str(exc))
