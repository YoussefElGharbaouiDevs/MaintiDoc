"""Registre local des interventions et approbations du service de démonstration (domaine SAN)."""
import json
import secrets
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from cybersecassist.domain import load_domain
from cybersecassist.security.accounts import authorize, fingerprint, registry, record
from cybersecassist.security.vault import seal, unseal

# SAN-MAN-001, page 7. Le manuel ne précise pas le statut de ces incidents.
HISTORY = [
    ("INC-104", "2026-09-18", "Fabric A", "Perte temporaire de chemin HBA1 ; surveillance"),
    ("INC-117", "2026-10-02", "Disque B03", "Pré-alerte ; examen du groupe de protection"),
    ("INC-125", "2026-10-20", "Volume VOL-DB", "Capacité à 88 % ; analyse de tendance"),
    ("INC-130", "2026-10-25", "Contrôleur B", "Événement non reproductible ; suivi"),
]


def equipment():
    return load_domain().service.target


def check_access(path, actor, equipment_id, action):
    user = authorize(path, actor, action, group=load_domain().service.group)
    if equipment_id != equipment():
        with registry(path) as db:
            record(db, user.uid, "equipment.access", False)
        raise PermissionError("Équipement hors du périmètre de la session de démonstration.")
    return user


@contextmanager
def database(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=15)) as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS approvals (
                token TEXT PRIMARY KEY, actor TEXT NOT NULL, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS tickets (
                number INTEGER PRIMARY KEY, token TEXT NOT NULL UNIQUE,
                equipment_id TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
                actor TEXT NOT NULL, created_at TEXT NOT NULL);
        """)
        with db:
            yield db


def history(path, actor, equipment_id):
    check_access(path, actor, equipment_id, "get_equipment_history")
    keys = ("id", "date", "component", "observation")
    return {"equipment_id": equipment_id, "interventions": [dict(zip(keys, row)) for row in HISTORY]}


def open_tickets(path, actor, equipment_id):
    check_access(path, actor, equipment_id, "get_open_tickets")
    with database(path) as db:
        rows = db.execute("SELECT number, title, description, created_at FROM tickets "
                          "WHERE equipment_id=? ORDER BY number DESC", (equipment_id,))
        tickets = [{**dict(r), "title": unseal(Path(path).parent, r["title"]).decode(),
                    "description": unseal(Path(path).parent, r["description"]).decode()} for r in rows]
        return {"equipment_id": equipment_id, "tickets": tickets}


def ticket_body(equipment_id, title, description):
    if not title.strip() or not description.strip():
        raise ValueError("Titre et description obligatoires.")
    return json.dumps([equipment_id, title, description], ensure_ascii=False)


def approve(path, actor, draft):
    """Appel réservé au bouton de confirmation de l'interface, hors des outils MCP."""
    user = check_access(path, actor, draft["equipment_id"], "ticket.approve")
    body = ticket_body(**draft)
    token = secrets.token_urlsafe(32)
    with database(path) as db:
        db.execute("INSERT INTO approvals VALUES (?, ?, ?)", (fingerprint(token), user.session_id, fingerprint(body)))
    return token


def create(path, actor, equipment_id, title, description, approval_token):
    user = check_access(path, actor, equipment_id, "create_ticket")
    body = ticket_body(equipment_id, title, description)
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        key = fingerprint(approval_token)
        grant = db.execute("SELECT actor, body FROM approvals WHERE token=?", (key,)).fetchone()
        if not grant or (grant["actor"], grant["body"]) != (user.session_id, fingerprint(body)):
            with registry(path) as log:
                record(log, user.uid, "ticket.commit", False)
            raise PermissionError("Approbation absente ou contenu modifié.")
        db.execute("""INSERT INTO tickets(token,equipment_id,title,description,actor,created_at)
                      VALUES (?,?,?,?,?,?) ON CONFLICT(token) DO NOTHING""",
                   (key, equipment_id, seal(Path(path).parent, title.encode()),
                    seal(Path(path).parent, description.encode()), user.uid, datetime.now(timezone.utc).isoformat()))
        number = db.execute("SELECT number FROM tickets WHERE token=?", (key,)).fetchone()[0]
    with registry(path) as log:
        record(log, user.uid, "ticket.commit", True)
    return {"ticket_id": f"MD-{number:05d}", "equipment_id": equipment_id, "status": "open"}
