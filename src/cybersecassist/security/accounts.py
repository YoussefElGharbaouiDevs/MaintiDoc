"""Identités locales, sessions révocables et journal technique du prototype."""
import argparse
import getpass
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from cybersecassist.domain import load_domain
from cybersecassist.settings import data_dir

SESSION_SECONDS = 8 * 3600
RETENTION_SECONDS = 30 * 86400
EMPLOYEE, ANALYST = "employee", "analyst"
ROLES = (EMPLOYEE, ANALYST)
LEGACY_ROLES = {"lecteur": EMPLOYEE, "technicien": ANALYST}
READ = {"session", "document.read", "document.search", "generation", "search.request",
        "threat.lookup", "incident.report", "incident.history"}  # L’historique est limité à ses propres signalements.
ANALYST_ONLY = {"document.import", "asset.read", "incident.tickets", "incident.approve", "incident.create", "incident.update"}
DENIED = "Accès refusé ou session expirée."
QUOTA = "Limite horaire atteinte pour ce compte. Réessayez plus tard."


@dataclass(frozen=True)
class Identity:
    uid: str
    login: str
    role: str
    group: str
    session_id: str


@contextmanager
def registry(path):
    location = Path(path).with_name("security.sqlite")
    location.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(location, timeout=15)) as db, db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                uid TEXT PRIMARY KEY, login TEXT UNIQUE NOT NULL, salt BLOB NOT NULL,
                verifier BLOB NOT NULL, role TEXT NOT NULL, team TEXT NOT NULL,
                failures INTEGER DEFAULT 0, blocked_until INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS sessions (
                fingerprint TEXT PRIMARY KEY, uid TEXT NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS audit (
                ts INTEGER NOT NULL, uid TEXT, action TEXT NOT NULL, allowed INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS audit_time ON audit(ts);
            CREATE TABLE IF NOT EXISTS account_admin (uid TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS signups (
                id TEXT PRIMARY KEY, login TEXT UNIQUE NOT NULL, salt BLOB NOT NULL,
                verifier BLOB NOT NULL, requested INTEGER NOT NULL);
        """)
        legacy = tuple(LEGACY_ROLES)
        if db.execute("SELECT 1 FROM users WHERE role IN (?,?) LIMIT 1", legacy).fetchone():
            for old, new in LEGACY_ROLES.items():
                db.execute("UPDATE users SET role=? WHERE role=?", (new, old))
            db.commit()
        yield db


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()


def verifier(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def record(db, uid, action, allowed):
    now = int(time.time())
    db.execute("DELETE FROM audit WHERE ts < ?", (now - RETENTION_SECONDS,))
    db.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
    db.execute("INSERT INTO audit VALUES(?,?,?,?)", (now, uid, action, int(allowed)))


def account_fields(login, password, role, group):
    login, group = login.strip().lower(), group.strip().lower()
    if not all(re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", s) for s in (login, group)):
        raise ValueError("Identifiant ou groupe invalide.")
    if role not in ROLES or not 12 <= len(password) <= 256:
        raise ValueError("Choisir un rôle valide et un mot de passe de 12 à 256 caractères.")
    salt = secrets.token_bytes(16)
    return login, group, salt, verifier(password, salt)


def set_account(path, login, password, role, group, admin=False):
    """admin=True ajoute la gestion des inscriptions ; False ne la retire pas."""
    login, group, salt, digest = account_fields(login, password, role, group)
    with registry(path) as db:
        db.execute("""INSERT INTO users(uid,login,salt,verifier,role,team) VALUES(?,?,?,?,?,?)
                   ON CONFLICT(login) DO UPDATE SET salt=excluded.salt,verifier=excluded.verifier,
                   role=excluded.role,team=excluded.team,failures=0,blocked_until=0""",
                   (secrets.token_hex(16), login, salt, digest, role, group))
        uid = db.execute("SELECT uid FROM users WHERE login=?", (login,)).fetchone()[0]
        db.execute("DELETE FROM sessions WHERE uid=?", (uid,))
        db.execute("DELETE FROM signups WHERE login=?", (login,))
        if admin:
            db.execute("INSERT OR IGNORE INTO account_admin VALUES(?)", (uid,))
        record(db, uid, "account.set", True)


def disable_account(path, login):
    with registry(path) as db:
        row = db.execute("SELECT uid FROM users WHERE login=?", (login.strip().lower(),)).fetchone()
        if not row:
            raise ValueError("Compte inconnu.")
        db.execute("DELETE FROM sessions WHERE uid=?", (row["uid"],))
        db.execute("DELETE FROM account_admin WHERE uid=?", (row["uid"],))
        db.execute("DELETE FROM users WHERE uid=?", (row["uid"],))
        record(db, row["uid"], "account.disable", True)


def login_user(path, login, password):
    now = int(time.time())
    token = None
    with registry(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM users WHERE login=?", (login.strip().lower(),)).fetchone()
        candidate = verifier(password[:256], row["salt"] if row else bytes(16))
        if row and row["blocked_until"] <= now:
            if len(password) <= 256 and hmac.compare_digest(candidate, row["verifier"]):
                token = secrets.token_urlsafe(32)
                db.execute("INSERT INTO sessions VALUES(?,?,?)", (fingerprint(token), row["uid"], now + SESSION_SECONDS))
                db.execute("UPDATE users SET failures=0,blocked_until=0 WHERE uid=?", (row["uid"],))
            else:
                failures = row["failures"] + 1
                blocked = failures >= 5
                db.execute("UPDATE users SET failures=?,blocked_until=? WHERE uid=?",
                           (0 if blocked else failures, now + 300 if blocked else 0, row["uid"]))
        record(db, row["uid"] if row else None, "login", bool(token))
    if not token:
        raise PermissionError("Connexion refusée. Vérifiez vos identifiants ou réessayez plus tard.")
    return token


def open_session(path, uid, seconds=900):
    """Session courte pour un canal lié (WhatsApp) : mêmes droits et mêmes contrôles que sur le web."""
    token = secrets.token_urlsafe(32)
    with registry(path) as db:
        if not db.execute("SELECT 1 FROM users WHERE uid=?", (uid,)).fetchone():
            raise PermissionError(DENIED)
        db.execute("INSERT INTO sessions VALUES(?,?,?)", (fingerprint(token), uid, int(time.time()) + seconds))
        record(db, uid, "channel.session", True)
    return token


def logout(path, token):
    with registry(path) as db:
        sid = fingerprint(token)
        row = db.execute("SELECT uid FROM sessions WHERE fingerprint=?", (sid,)).fetchone()
        db.execute("DELETE FROM sessions WHERE fingerprint=?", (sid,))
        if row:
            record(db, row["uid"], "logout", True)


def authorize(path, token, action, group=None):
    """Le serveur relit le rôle et le groupe à partir du secret de session."""
    sid = fingerprint(token or "")
    service = load_domain().service
    with registry(path) as db:
        row = db.execute("""SELECT u.uid,login,role,team FROM users u JOIN sessions s ON s.uid=u.uid
                           WHERE s.fingerprint=? AND s.expires>?""", (sid, int(time.time()))).fetchone()
        allowed = bool(row and (group is None or row["team"] == group) and (
            action in READ or (action in ANALYST_ONLY and row["role"] == ANALYST)
            or (service and row["team"] == service.group and (action in service.reads or
                (action in {"ticket.approve", service.create} and row["role"] == ANALYST)))))
        exceeded = False
        quotas = {"generation": 20, "search.request": 60}
        if action in quotas and allowed:
            db.execute("BEGIN IMMEDIATE")
            recent = db.execute("SELECT count(*) FROM audit WHERE uid=? AND action=? AND allowed=1 AND ts>?",
                                (row["uid"], action, int(time.time()) - 3600)).fetchone()[0]
            allowed = recent < quotas[action]
            exceeded = not allowed
        if action != "session" or not allowed:
            record(db, row["uid"] if row else None, action, allowed)
    if not allowed:
        raise PermissionError(QUOTA if exceeded else DENIED)
    return Identity(row["uid"], row["login"], row["role"], row["team"], sid)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Créer ou mettre à jour un compte local CyberSecAssist.")
    parser.add_argument("login")
    parser.add_argument("--role", choices=ROLES)
    parser.add_argument("--groupe")
    parser.add_argument("--admin", action="store_true",
                        help="donner la gestion des inscriptions (nécessaire pour un serveur ou Docker)")
    parser.add_argument("--desactiver", action="store_true")
    args = parser.parse_args()
    path = data_dir() / "security.sqlite"
    if args.desactiver:
        disable_account(path, args.login)
        print("Compte désactivé et sessions révoquées.")
        raise SystemExit(0)
    if not args.role or not args.groupe:
        parser.error("Indiquez --role et --groupe.")
    password = getpass.getpass("Mot de passe : ")
    if password != getpass.getpass("Confirmer : "):
        parser.error("Les mots de passe diffèrent.")
    set_account(path, args.login, password, args.role, args.groupe, admin=args.admin)
    print("Compte enregistré.")
