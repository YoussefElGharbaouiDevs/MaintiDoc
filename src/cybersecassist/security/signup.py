"""Inscription locale et attribution des accès depuis l'interface."""
import hmac
import os
import re
import secrets
import time
from pathlib import Path

from cybersecassist.domain import load_domain
from cybersecassist.security.accounts import ANALYST, DENIED, EMPLOYEE, ROLES, account_fields, fingerprint, record, registry


def _installation(db):
    if db.execute("SELECT 1 FROM account_admin JOIN users USING(uid) LIMIT 1").fetchone():
        return "configured"
    return "existing" if db.execute("SELECT 1 FROM users LIMIT 1").fetchone() else "new"


def installation(path):
    with registry(path) as db:
        return _installation(db)


def setup_file(path):
    return Path(path).with_name("activation-cybersecassist.txt")


def prepare_setup_file(path):
    """Le fichier reste sur le PC hôte et sa valeur n'est jamais affichée."""
    with registry(path) as db:
        db.execute("BEGIN IMMEDIATE")
        if _installation(db) == "configured":
            return None
        target = setup_file(path)
        if not target.exists():
            with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(secrets.token_urlsafe(32).encode("ascii"))
        return target


def _valid_proof(path, proof):
    if not proof or len(proof) > 128:
        return False
    try:
        expected = setup_file(path).read_bytes()
    except FileNotFoundError:
        return False
    return len(expected) >= 32 and hmac.compare_digest(expected, proof)


def register(path, login, password, *, local_setup=False, proof=None):
    login, _, salt, digest = account_fields(login, password, EMPLOYEE, load_domain().default_group)
    uid = secrets.token_hex(16)
    with registry(path) as db:
        db.execute("BEGIN IMMEDIATE")
        stage = _installation(db)
        bootstrap = stage == "new" and local_setup
        if proof is not None and stage != "configured":
            if not _valid_proof(path, proof):
                raise PermissionError("Fichier d’activation incorrect.")
            bootstrap = True
        if db.execute("SELECT 1 FROM users WHERE login=?", (login,)).fetchone():
            raise ValueError("Cet identifiant est indisponible.")
        if bootstrap:
            db.execute("INSERT INTO users(uid,login,salt,verifier,role,team) VALUES(?,?,?,?,?,?)",
                       (uid, login, salt, digest, ANALYST, load_domain().default_group))
            db.execute("DELETE FROM signups WHERE login=?", (login,))
            db.execute("INSERT INTO account_admin VALUES(?)", (uid,))
            record(db, uid, "account.bootstrap", True)
        else:
            if db.execute("SELECT 1 FROM signups WHERE login=?", (login,)).fetchone():
                raise ValueError("Cet identifiant est indisponible.")
            db.execute("INSERT INTO signups VALUES(?,?,?,?,?)", (uid, login, salt, digest, int(time.time())))
            record(db, uid, "account.request", True)
    if bootstrap:
        setup_file(path).unlink(missing_ok=True)
    return bootstrap


def _session(db, token):
    row = db.execute("""SELECT u.uid, a.uid IS NOT NULL AS admin FROM sessions s
                     JOIN users u ON u.uid=s.uid LEFT JOIN account_admin a ON a.uid=u.uid
                     WHERE s.fingerprint=? AND s.expires>?""", (fingerprint(token or ""), int(time.time()))).fetchone()
    if not row:
        raise PermissionError(DENIED)
    return row


def claim_existing(path, token, proof):
    with registry(path) as db:
        db.execute("BEGIN IMMEDIATE")
        actor = _session(db, token)
        if _installation(db) != "existing" or not _valid_proof(path, proof):
            raise PermissionError("Activation refusée.")
        db.execute("INSERT INTO account_admin VALUES(?)", (actor["uid"],))
        record(db, actor["uid"], "account.bootstrap", True)
    setup_file(path).unlink(missing_ok=True)


def pending_requests(path, token):
    with registry(path) as db:
        if not _session(db, token)["admin"]:
            return None
        return [dict(row) for row in db.execute("SELECT id,login FROM signups ORDER BY requested,login")]


def decide(path, token, request_id, *, accept, role=EMPLOYEE, group=None):
    group = (group or load_domain().default_group).strip().lower()
    with registry(path) as db:
        db.execute("BEGIN IMMEDIATE")
        actor = _session(db, token)
        if not actor["admin"]:
            raise PermissionError(DENIED)
        request = db.execute("SELECT * FROM signups WHERE id=?", (request_id,)).fetchone()
        if not request:
            raise ValueError("Cette demande a déjà été traitée.")
        if accept:
            if role not in ROLES or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", group):
                raise ValueError("Rôle ou groupe invalide.")
            db.execute("INSERT INTO users(uid,login,salt,verifier,role,team) VALUES(?,?,?,?,?,?)",
                       (request_id, request["login"], request["salt"], request["verifier"], role, group))
        db.execute("DELETE FROM signups WHERE id=?", (request_id,))
        record(db, actor["uid"], "account.accept" if accept else "account.decline", True)
