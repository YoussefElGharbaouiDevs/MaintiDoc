"""Registre des incidents : brouillons, approbations liées au contenu exact, tickets, historique et inventaire fictif."""
import json
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cybersecassist.analysis.privacy import mask
from cybersecassist.analysis.severity import CATEGORIES, LEVELS
from cybersecassist.domain import load_domain
from cybersecassist.security.accounts import ANALYST, authorize, fingerprint, record, registry
from cybersecassist.security.vault import seal, unseal
from cybersecassist.threat import snapshots

APPROVAL_SECONDS = 600
STATUSES = ("open", "in_progress", "contained", "closed")
FIELDS = ("title", "description", "category", "severity", "evidence")
LIMITS = {"title": 160, "description": 6000}


@contextmanager
def database(path):
    location = Path(path).with_name("incidents.sqlite")
    location.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(location, timeout=15)) as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS incidents (
                number INTEGER PRIMARY KEY, draft TEXT UNIQUE, created TEXT NOT NULL, team TEXT NOT NULL, reporter TEXT NOT NULL,
                category TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL, body BLOB NOT NULL, source TEXT NOT NULL,
                approver TEXT, updated TEXT);
            CREATE TABLE IF NOT EXISTS drafts (
                id TEXT PRIMARY KEY, created TEXT NOT NULL, team TEXT NOT NULL, reporter TEXT NOT NULL, body BLOB NOT NULL,
                digest TEXT NOT NULL, status TEXT NOT NULL, reviewer TEXT, reason TEXT, incident INTEGER, channel TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS approvals (
                token TEXT PRIMARY KEY, session TEXT NOT NULL, draft TEXT NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS assets (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, team TEXT NOT NULL, internet INTEGER NOT NULL, software TEXT NOT NULL);
        """)
        with db:
            yield db


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _folder(path):
    return Path(path).parent


def _seal(path, body):
    return seal(_folder(path), json.dumps(body, ensure_ascii=False).encode())


def _open(path, blob):
    return json.loads(unseal(_folder(path), blob, legacy=False))


def is_soc(user):
    """Les analystes du groupe principal traitent les incidents de tous les groupes ; les autres, ceux du leur."""
    return user.role == ANALYST and user.group == load_domain().default_group


def _scope(user):
    """Condition SQL limitant ce que la personne peut lire."""
    if is_soc(user):
        return "1=1", ()
    if user.role == ANALYST:
        return "team=?", (user.group,)
    return "reporter=?", (user.uid,)


def clean_body(values):
    """Contenu exact d’un ticket : champs connus, bornés, sans secret ni numéro personnel."""
    body = {"title": mask(" ".join(str(values.get("title", "")).split()))[:LIMITS["title"]],
            "description": mask(str(values.get("description", "")).strip())[:LIMITS["description"]],
            "category": values.get("category"), "severity": values.get("severity"),
            "evidence": [mask(str(item))[:400] for item in (values.get("evidence") or [])][:12]}
    if not body["title"] or not body["description"]:
        raise ValueError("Titre et description obligatoires.")
    if body["category"] not in CATEGORIES or body["severity"] not in LEVELS:
        raise ValueError("Catégorie ou gravité inconnue.")
    return body


def digest_of(draft_id, body):
    return fingerprint(json.dumps([draft_id, *(body[k] for k in FIELDS)], ensure_ascii=False))


# ---------------------------------------------------------------- brouillons

def submit(path, actor, values, channel="web"):
    user = authorize(path, actor, "incident.report")
    body, draft_id = clean_body(values), secrets.token_hex(8)
    with database(path) as db:
        db.execute("INSERT INTO drafts(id,created,team,reporter,body,digest,status,channel) VALUES(?,?,?,?,?,?,'pending',?)",
                   (draft_id, now(), user.group, user.uid, _seal(path, body), digest_of(draft_id, body), channel))
    return draft_id


def _names(path):
    with registry(path) as db:
        return {r["uid"]: r["login"] for r in db.execute("SELECT uid,login FROM users")}


def _draft(path, row, names):
    return {"id": row["id"], "created": row["created"], "group": row["team"], "reporter": names.get(row["reporter"], "compte supprimé"),
            "status": row["status"], "digest": row["digest"], "reason": row["reason"], "channel": row["channel"],
            "reviewer": names.get(row["reviewer"]), "incident_id": f"INC-{row['incident']:05d}" if row["incident"] else None,
            **_open(path, row["body"])}


def drafts(path, actor, only_pending=False):
    user = authorize(path, actor, "incident.history")
    where, values = _scope(user)
    with database(path) as db:
        rows = db.execute(f"SELECT * FROM drafts WHERE {where}" + (" AND status='pending'" if only_pending else "")
                          + " ORDER BY created DESC, rowid DESC LIMIT 100", values).fetchall()
    names = _names(path)
    return [_draft(path, row, names) for row in rows]


def draft(path, actor, draft_id):
    user = authorize(path, actor, "incident.history")
    with database(path) as db:
        row = _visible_draft(db, path, user, draft_id, "incident.read")
    return _draft(path, row, _names(path))


def _visible_draft(db, path, user, draft_id, action):
    where, values = _scope(user)
    row = db.execute(f"SELECT * FROM drafts WHERE id=? AND {where}", (draft_id, *values)).fetchone()
    if not row:
        with registry(path) as log:
            record(log, user.uid, action, False)
        raise PermissionError("Brouillon introuvable ou hors de votre périmètre.")
    return row


def _pending(row):
    if row["status"] != "pending":
        raise ValueError("Ce brouillon a déjà été traité.")


def edit(path, actor, draft_id, values):
    """Toute modification change l’empreinte : une approbation déjà donnée ne vaut plus."""
    user = authorize(path, actor, "incident.approve")
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = _visible_draft(db, path, user, draft_id, "incident.edit")
        _pending(row)
        body = clean_body({**_open(path, row["body"]), **{k: v for k, v in values.items() if k in FIELDS and v is not None}})
        db.execute("UPDATE drafts SET body=?,digest=? WHERE id=?", (_seal(path, body), digest_of(draft_id, body), draft_id))
        db.execute("DELETE FROM approvals WHERE draft=?", (draft_id,))
    return digest_of(draft_id, body)


def approve(path, actor, draft_id, digest):
    """Réservé au bouton de l’interface : l’analyste approuve l’empreinte du contenu affiché. Jeton unique et court."""
    user = authorize(path, actor, "incident.approve")
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = _visible_draft(db, path, user, draft_id, "incident.approve")
        _pending(row)
        if row["digest"] != digest:
            raise ValueError("Le brouillon a changé depuis son affichage. Relisez-le avant d’approuver.")
        token = secrets.token_urlsafe(32)
        db.execute("DELETE FROM approvals WHERE expires<?", (int(time.time()),))
        db.execute("INSERT INTO approvals VALUES(?,?,?,?,?)",
                   (fingerprint(token), user.session_id, draft_id, digest, int(time.time()) + APPROVAL_SECONDS))
    return token


def reject(path, actor, draft_id, reason):
    user = authorize(path, actor, "incident.approve")
    reason = mask(" ".join(reason.split()))[:400]
    if not reason:
        raise ValueError("Indiquez le motif du refus.")
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        _pending(_visible_draft(db, path, user, draft_id, "incident.reject"))
        db.execute("UPDATE drafts SET status='rejected',reviewer=?,reason=? WHERE id=?", (user.uid, reason, draft_id))
        db.execute("DELETE FROM approvals WHERE draft=?", (draft_id,))


def create(path, actor, draft_id, title, description, category, severity, evidence, approval_token):
    """Crée le ticket si le jeton correspond à cette session et à ce contenu exact ; le rejouer renvoie le même ticket."""
    user = authorize(path, actor, "incident.create")
    body = {"title": title, "description": description, "category": category, "severity": severity, "evidence": evidence}
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        grant = db.execute("SELECT * FROM approvals WHERE token=?", (fingerprint(approval_token),)).fetchone()
        row = db.execute("SELECT * FROM drafts WHERE id=?", (draft_id,)).fetchone()
        exact = digest_of(draft_id, body)
        valid = (grant and row and grant["session"] == user.session_id and grant["draft"] == draft_id
                 and grant["digest"] == exact == row["digest"])
        existing = db.execute("SELECT number FROM incidents WHERE draft=?", (draft_id,)).fetchone() if valid else None
        if not existing and (not valid or grant["expires"] < time.time() or row["status"] != "pending"):
            with registry(path) as log:
                record(log, user.uid, "ticket.commit", False)
            raise PermissionError("Approbation absente, expirée ou contenu modifié.")
        if existing:
            number = existing["number"]
        else:
            number = db.execute("""INSERT INTO incidents(draft,created,team,reporter,category,severity,status,body,source,approver)
                                   VALUES(?,?,?,?,?,?,'open',?,'user',?)""",
                                (draft_id, now(), row["team"], row["reporter"], category, severity, _seal(path, body), user.uid)).lastrowid
            db.execute("UPDATE drafts SET status='approved',reviewer=?,incident=? WHERE id=?", (user.uid, number, draft_id))
    with registry(path) as log:
        record(log, user.uid, "ticket.commit", True)
    return {"ticket_id": f"INC-{number:05d}", "status": "open"}


# ---------------------------------------------------------------- incidents et inventaire

def _incident(path, row, names):
    body = _open(path, row["body"])
    return {"id": f"INC-{row['number']:05d}", "created": row["created"], "group": row["team"], "category": row["category"],
            "severity": row["severity"], "status": row["status"], "source": row["source"], "updated": row["updated"],
            "reporter": names.get(row["reporter"], "données fictives" if row["source"] == "synthetic" else "compte supprimé"),
            **{k: body.get(k) for k in ("title", "description", "evidence", "actions_taken", "resolution") if body.get(k)}}


def incidents(path, actor, category=None, open_only=False, limit=50, action="incident.history"):
    user = authorize(path, actor, action)
    where, values = _scope(user)
    if category:
        where, values = where + " AND category=?", (*values, category)
    if open_only:
        where += " AND status<>'closed'"
    with database(path) as db:
        rows = db.execute(f"SELECT * FROM incidents WHERE {where} ORDER BY created DESC, number DESC LIMIT ?",
                          (*values, max(1, min(int(limit), 100)))).fetchall()
    names = _names(path)
    return [_incident(path, row, names) for row in rows]


def set_status(path, actor, incident_id, status):
    """Changement fait à la main par un analyste ; aucun outil exposé au modèle ne le permet."""
    user = authorize(path, actor, "incident.update")
    found = re.fullmatch(r"INC-(\d{5,})", incident_id)
    if status not in STATUSES or not found:
        raise ValueError("Incident ou statut inconnu.")
    where, values = _scope(user)
    with database(path) as db:
        changed = db.execute(f"UPDATE incidents SET status=?,updated=? WHERE number=? AND {where}",
                             (status, now(), int(found[1]), *values)).rowcount
    with registry(path) as log:
        record(log, user.uid, "incident.status", bool(changed))
    if not changed:
        raise PermissionError("Incident introuvable ou hors de votre périmètre.")


def _version(value):
    return tuple(int(n) for n in re.findall(r"\d+", value)[:5])


def _affected(version, entry):
    cpe = entry["criteria"].split(":")
    if not any(k in entry for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")):
        return cpe[5] in ("*", version)
    current = _version(version)
    return not (("versionStartIncluding" in entry and current < _version(entry["versionStartIncluding"]))
                or ("versionStartExcluding" in entry and current <= _version(entry["versionStartExcluding"]))
                or ("versionEndIncluding" in entry and current > _version(entry["versionEndIncluding"]))
                or ("versionEndExcluding" in entry and current >= _version(entry["versionEndExcluding"])))


def asset_exposure(path, actor, asset_id):
    """Croise l’inventaire fictif avec KEV et NVD. Sans fiche NVD, le produit correspond mais la version reste à vérifier."""
    user = authorize(path, actor, "asset.read")
    with database(path) as db:
        row = db.execute("SELECT * FROM assets WHERE id=?", (asset_id.upper(),)).fetchone()
    if not row or not (is_soc(user) or row["team"] == user.group):
        raise PermissionError("Équipement introuvable ou hors de votre périmètre.")
    exposures = []
    with snapshots.database() as db:
        kev, nvd = snapshots.feed_state(db, "kev"), snapshots.feed_state(db, "nvd")
        catalogue = [(r["cve"], json.loads(r["record"])) for r in db.execute("SELECT cve,record FROM kev")]
        for software in json.loads(row["software"]):
            for cve, entry in catalogue:
                if (entry["vendor"] or "").lower() != software["vendor"].lower() or software["product"].lower() not in (entry["product"] or "").lower():
                    continue
                known = db.execute("SELECT record FROM nvd WHERE cve=?", (cve,)).fetchone()
                listed = json.loads(known["record"])["affected"] if known else []
                matches = [a for a in listed
                           if software["cpe"] == a["criteria"].split(":")[4]]
                touched = any(_affected(software["version"], a) for a in matches)
                if matches and not touched and len(listed) < snapshots.MAX_MATCHES:
                    continue  # Une fiche coupée ne permet pas d’écarter la version.
                exposures.append({"cve": cve, "software": f"{software['product']} {software['version']}", "name": entry["name"],
                                  "due_date": entry["due_date"], "ransomware_use": entry["ransomware_use"],
                                  "version_check": "affected" if touched else "to_verify"})
    exposures.sort(key=lambda e: e["cve"], reverse=True)
    exposures.sort(key=lambda e: e["version_check"] != "affected")
    return {"asset_id": row["id"], "name": row["name"], "group": row["team"], "internet_facing": bool(row["internet"]),
            "synthetic": True, "exposures": exposures[:10], "total": len(exposures), "kev": kev, "nvd": nvd}


def assets(path, actor):
    user = authorize(path, actor, "asset.read")
    with database(path) as db:
        rows = db.execute("SELECT * FROM assets ORDER BY id").fetchall()
    return [{"id": r["id"], "name": r["name"], "group": r["team"], "internet_facing": bool(r["internet"]),
             "software": json.loads(r["software"])} for r in rows if is_soc(user) or r["team"] == user.group]
