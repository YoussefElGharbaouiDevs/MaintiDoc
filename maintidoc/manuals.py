"""Archive locale des PDF originaux et de leurs révisions indexées."""
import sqlite3
import hashlib
import argparse
import os
import re
from contextlib import closing
from pathlib import Path

from maintidoc.domain import load_domain
from maintidoc.paths import PROJECT_ROOT
from maintidoc.security import authorize, registry, record, DENIED
from maintidoc.vault import seal, unseal, PREFIX


def _archive(path, group, name, digest, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=15)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS files (digest TEXT PRIMARY KEY, content BLOB NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS revisions (name TEXT, digest TEXT, PRIMARY KEY(name, digest))")
        db.execute("""CREATE TABLE IF NOT EXISTS grants (
                   team TEXT, name TEXT, digest TEXT, PRIMARY KEY(team,name,digest))""")
        encrypted = db.execute("SELECT substr(content,1,?) FROM files WHERE digest=?",
                               (len(PREFIX), digest)).fetchone()
        if not encrypted or encrypted[0] != PREFIX:
            db.execute("INSERT INTO files VALUES(?,?) ON CONFLICT(digest) DO UPDATE SET content=excluded.content",
                       (digest, seal(path.parent, content)))
        db.execute("INSERT OR IGNORE INTO revisions VALUES(?,?)", (name, digest))
        db.execute("INSERT OR IGNORE INTO grants VALUES(?,?,?)", (group, name, digest))


def save_manual(path, token, name, digest, content):
    actor = authorize(path, token, "document.import")
    if hashlib.sha256(content).hexdigest() != digest:
        raise ValueError("Empreinte du manuel incorrecte.")
    _archive(path, actor.group, name, digest, content)


def bundled_manual(path, token):
    corpus = load_domain().corpus
    actor = authorize(path, token, "document.read", group=corpus.group)
    source = corpus.path
    content = source.read_bytes()
    _archive(path, actor.group, source.name, hashlib.sha256(content).hexdigest(), content)
    return content, source.name


def list_manuals(path, token):
    actor = authorize(path, token, "session")
    if not path.is_file():
        return []
    with closing(sqlite3.connect(path, timeout=15)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='grants'").fetchone():
            return []
        return db.execute("SELECT name,digest FROM grants WHERE team=? ORDER BY rowid DESC", (actor.group,)).fetchall()


def check_manual(path, token, name, digest, action="document.read"):
    actor = authorize(path, token, "session")
    allowed = False
    if path.is_file():
        with closing(sqlite3.connect(path, timeout=15)) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='grants'").fetchone():
                allowed = bool(db.execute("SELECT 1 FROM grants WHERE team=? AND name=? AND digest=?",
                                          (actor.group, name, digest)).fetchone())
    with registry(path) as db:
        record(db, actor.uid, action, allowed)
    if not allowed:
        raise PermissionError(DENIED)
    return actor


def read_manual(path, token, name, digest):
    check_manual(path, token, name, digest)
    with closing(sqlite3.connect(path, timeout=15)) as db:
        data = unseal(path.parent, db.execute("SELECT content FROM files WHERE digest=?", (digest,)).fetchone()[0])
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Intégrité du PDF invalide.")
        return data


def grant_archived(path, name, digest, group):
    """Administration locale d'une révision existante, y compris avant la partie 5."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", group):
        raise ValueError("Groupe invalide.")
    with closing(sqlite3.connect(path, timeout=15)) as db, db:
        if not db.execute("SELECT 1 FROM revisions WHERE name=? AND digest=?", (name, digest)).fetchone():
            raise ValueError("Révision introuvable.")
        db.execute("""CREATE TABLE IF NOT EXISTS grants (
                   team TEXT, name TEXT, digest TEXT, PRIMARY KEY(team,name,digest))""")
        db.execute("INSERT OR IGNORE INTO grants VALUES(?,?,?)", (group, name, digest))
    with registry(path) as log:
        record(log, None, "document.grant", True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Administrer les accès aux PDF archivés.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("liste")
    grant = sub.add_parser("attribuer")
    revoke = sub.add_parser("retirer")
    for action in (grant, revoke):
        action.add_argument("nom")
        action.add_argument("sha256")
        action.add_argument("groupe")
    args = parser.parse_args()
    archive = Path(os.getenv("MAINTIDOC_DATA_DIR", PROJECT_ROOT / "data")) / "manuals.sqlite"
    if not archive.is_file():
        parser.exit(message="Archive vide.\n")
    if args.command == "liste":
        with closing(sqlite3.connect(archive)) as db:
            for name, digest in db.execute("SELECT name,digest FROM revisions ORDER BY name"):
                print(name, digest, sep="\t")
    elif args.command == "attribuer":
        grant_archived(archive, args.nom, args.sha256, args.groupe)
    else:
        with closing(sqlite3.connect(archive)) as db, db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='grants'").fetchone():
                db.execute("DELETE FROM grants WHERE team=? AND name=? AND digest=?",
                           (args.groupe, args.nom, args.sha256))
        with registry(archive) as log:
            record(log, None, "document.revoke", True)
