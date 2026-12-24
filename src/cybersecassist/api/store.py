"""Demandes des utilisateurs : contenu chiffré, visible par son auteur seulement, supprimé après 30 jours."""
import json
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from cybersecassist.security.vault import seal, unseal

RETENTION_SECONDS = 30 * 86400
CODE_SECONDS = 600


@contextmanager
def database(path):
    location = Path(path).with_name("assistant.sqlite")
    location.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(location, timeout=15)) as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, uid TEXT NOT NULL, created INTEGER NOT NULL, status TEXT NOT NULL,
                stage TEXT NOT NULL, request BLOB NOT NULL, result BLOB, draft TEXT);
            CREATE INDEX IF NOT EXISTS messages_uid ON messages(uid, created);
            CREATE TABLE IF NOT EXISTS links (phone TEXT PRIMARY KEY, uid TEXT NOT NULL, created INTEGER NOT NULL, sealed BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS link_codes (code TEXT PRIMARY KEY, uid TEXT NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS telegram_links (chat TEXT PRIMARY KEY, uid TEXT NOT NULL, created INTEGER NOT NULL, sealed BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS telegram_codes (code TEXT PRIMARY KEY, uid TEXT NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS deliveries (id TEXT PRIMARY KEY, received INTEGER NOT NULL);
        """)
        with db:
            yield db


def _seal(path, value):
    return seal(Path(path).parent, json.dumps(value, ensure_ascii=False).encode())


def _open(path, blob):
    return json.loads(unseal(Path(path).parent, blob, legacy=False)) if blob else None


def add(path, uid, request):
    identifier = secrets.token_hex(12)
    with database(path) as db:
        db.execute("DELETE FROM messages WHERE created<?", (int(time.time()) - RETENTION_SECONDS,))
        db.execute("INSERT INTO messages(id,uid,created,status,stage,request) VALUES(?,?,?,'waiting','En attente',?)",
                   (identifier, uid, int(time.time()), _seal(path, request)))
    return identifier


def set_stage(path, identifier, stage):
    with database(path) as db:
        db.execute("UPDATE messages SET status='running',stage=? WHERE id=?", (stage, identifier))


def finish(path, identifier, result=None, error=None):
    with database(path) as db:
        db.execute("UPDATE messages SET status=?,stage=?,result=? WHERE id=?",
                   ("failed" if error else "done", error or "Terminé", _seal(path, result) if result else None, identifier))


def interrupt_unfinished(path):
    """Au démarrage : une demande interrompue par un arrêt ne doit pas rester « en cours » pour toujours."""
    with database(path) as db:
        db.execute("UPDATE messages SET status='failed',stage='Interrompue par un redémarrage. Relancez la demande.' "
                   "WHERE status IN ('waiting','running')")
        db.execute("UPDATE messages SET draft=NULL WHERE draft='…'")


def _message(path, row):
    return {"id": row["id"], "created": row["created"], "status": row["status"], "stage": row["stage"], "draft_id": row["draft"],
            "request": _open(path, row["request"]), "result": _open(path, row["result"])}


def get(path, uid, identifier):
    with database(path) as db:
        row = db.execute("SELECT * FROM messages WHERE id=? AND uid=?", (identifier, uid)).fetchone()
    if not row:
        raise LookupError("Demande introuvable.")
    return _message(path, row)


def listing(path, uid, limit=30):
    with database(path) as db:
        rows = db.execute("SELECT * FROM messages WHERE uid=? ORDER BY created DESC, rowid DESC LIMIT ?", (uid, limit)).fetchall()
    return [_message(path, row) for row in rows]


def delete(path, uid, identifier):
    with database(path) as db:
        if not db.execute("DELETE FROM messages WHERE id=? AND uid=? AND status IN ('done','failed')", (identifier, uid)).rowcount:
            raise LookupError("Demande introuvable ou en cours.")


def set_draft(path, identifier, draft_id):
    """Faux si la demande a déjà donné lieu à un signalement."""
    with database(path) as db:
        return bool(db.execute("UPDATE messages SET draft=? WHERE id=? AND draft IS NULL", (draft_id, identifier)).rowcount)


def clear_draft(path, identifier):
    with database(path) as db:
        db.execute("UPDATE messages SET draft=NULL WHERE id=? AND draft='…'", (identifier,))
