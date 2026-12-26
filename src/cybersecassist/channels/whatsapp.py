"""Canal WhatsApp Cloud API : webhook signé, liaison par code à usage unique, réponse dans la même conversation.

L’approbation d’un ticket reste dans l’application web. Un message sans compte lié n’est jamais transmis au modèle.
"""
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from pathlib import Path

import httpx

from cybersecassist.agent.reading import spoken_text, synthesize
from cybersecassist.agent.speech import transcribe
from cybersecassist.api import store
from cybersecassist.api.images import MAX_BYTES, clean_image
from cybersecassist.security.accounts import authorize, fingerprint, open_session
from cybersecassist.security.vault import seal, unseal
from cybersecassist.settings import data_warning, destinations

log = logging.getLogger("cybersecassist")
GRAPH = "https://graph.facebook.com"
CODE = re.compile(r"^\s*(?:lier|link)\s+([A-Z0-9]{8})\s*$", re.I)
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
NOTICE = f"Les messages passent par les serveurs de Meta, puis de {destinations()} (modèle) : n’envoyez ni mot de passe ni donnée confidentielle. {data_warning()}".strip()
HEARD = "J’ai compris : « {} »\n\nL’analyse est en cours. Si ce n’est pas ce que vous avez dit, renvoyez votre question."
HELP = ("Ce numéro n’est pas lié à un compte. Dans l’application web, ouvrez Réglages puis WhatsApp, et envoyez ici le code "
        "affiché, par exemple : LIER ABCD2345. " + NOTICE)


def settings():
    """Secrets lus dans l’environnement. Le canal reste fermé tant qu’il en manque un."""
    names = ("ACCESS_TOKEN", "PHONE_NUMBER_ID", "APP_SECRET", "VERIFY_TOKEN")
    values = {name: os.getenv(f"WHATSAPP_{name}", "") for name in names}
    return {**values, "VERSION": os.getenv("WHATSAPP_GRAPH_VERSION", "v23.0")} if all(values.values()) else None


def valid_signature(body, header, secret):
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), (header or "").encode())


# ---------------------------------------------------------------- liaison

def _phone_key(phone):
    return hashlib.sha256(f"whatsapp:{re.sub(r'[^0-9]', '', phone)}".encode()).hexdigest()


def new_code(path, uid):
    code = "".join(secrets.choice(ALPHABET) for _ in range(8))
    with store.database(path) as db:
        db.execute("DELETE FROM link_codes WHERE uid=? OR expires<?", (uid, int(time.time())))
        db.execute("INSERT INTO link_codes VALUES(?,?,?)", (fingerprint(code), uid, int(time.time()) + store.CODE_SECONDS))
    return code


def link(path, phone, code):
    with store.database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT uid FROM link_codes WHERE code=? AND expires>?", (fingerprint(code.upper()), int(time.time()))).fetchone()
        if not row:
            return False
        db.execute("DELETE FROM link_codes WHERE uid=?", (row["uid"],))
        db.execute("DELETE FROM links WHERE uid=?", (row["uid"],))
        db.execute("INSERT OR REPLACE INTO links VALUES(?,?,?,?)",
                   (_phone_key(phone), row["uid"], int(time.time()), seal(Path(path).parent, phone[-4:].encode())))
    return True


def linked_phone(path, uid):
    with store.database(path) as db:
        row = db.execute("SELECT sealed FROM links WHERE uid=?", (uid,)).fetchone()
    return unseal(Path(path).parent, row["sealed"], legacy=False).decode() if row else None


def unlink(path, uid):
    with store.database(path) as db:
        db.execute("DELETE FROM links WHERE uid=?", (uid,))


def _linked_uid(path, phone):
    with store.database(path) as db:
        row = db.execute("SELECT uid FROM links WHERE phone=?", (_phone_key(phone),)).fetchone()
    return row["uid"] if row else None


def _first_delivery(path, identifier):
    """Meta peut livrer deux fois le même message : un seul traitement."""
    with store.database(path) as db:
        db.execute("DELETE FROM deliveries WHERE received<?", (int(time.time()) - 7 * 86400,))
        return bool(db.execute("INSERT OR IGNORE INTO deliveries VALUES(?,?)", (fingerprint(identifier), int(time.time()))).rowcount)


# ---------------------------------------------------------------- messages

class Client:
    """Seule destination réseau : graph.facebook.com et l’hôte de fichiers que Meta indique pour un média reçu."""

    def __init__(self, config, transport=None):
        self.config = config
        self.base = f"{GRAPH}/{config['VERSION']}/{config['PHONE_NUMBER_ID']}"
        self.http = httpx.Client(timeout=30, transport=transport, headers={"Authorization": f"Bearer {config['ACCESS_TOKEN']}"})

    def send(self, phone, text):
        self.http.post(f"{self.base}/messages", json={
            "messaging_product": "whatsapp", "to": phone, "type": "text", "text": {"preview_url": False, "body": text[:4000]}}).raise_for_status()

    def send_voice(self, phone, sound):
        media = self.http.post(f"{self.base}/media", data={"messaging_product": "whatsapp"},
                               files={"file": ("reponse.ogg", sound, "audio/ogg; codecs=opus")}).raise_for_status().json()
        if not isinstance(media, dict) or not media.get("id"):
            raise ValueError("Identifiant du média WhatsApp absent.")
        self.http.post(f"{self.base}/messages", json={
            "messaging_product": "whatsapp", "to": phone, "type": "audio",
            "audio": {"id": media["id"], "voice": True}}).raise_for_status()

    def media(self, identifier):
        if not re.fullmatch(r"\d{1,40}", identifier):
            raise ValueError("Média inconnu.")
        details = self.http.get(f"{GRAPH}/{self.config['VERSION']}/{identifier}").raise_for_status().json()
        address = httpx.URL(details["url"])
        if address.scheme != "https" or not address.host.endswith((".facebook.com", ".fbsbx.com", ".fbcdn.net", ".whatsapp.net")) or int(details.get("file_size", 0)) > MAX_BYTES:
            raise ValueError("Média refusé.")
        content = self.http.get(details["url"]).raise_for_status().content
        if len(content) > MAX_BYTES:
            raise ValueError("Média trop volumineux.")
        return content


def reason(exc):
    """Cause d’un échec pour le journal : les codes de Meta seulement, car son message peut contenir le numéro."""
    if not isinstance(exc, httpx.HTTPStatusError):
        return type(exc).__name__
    try:
        error = exc.response.json()["error"]
        return f"Meta HTTP {exc.response.status_code}, code {int(error['code'])}, sous-code {int(error.get('error_subcode') or 0)}"
    except (ValueError, KeyError, TypeError, AttributeError):
        return f"Meta HTTP {exc.response.status_code}"


def _log_status(status):
    """Meta accepte un envoi puis signale plus tard s’il a échoué ; sans cette trace, la réponse semble partie."""
    if status.get("status") == "failed":
        codes = ", ".join(str(e.get("code")) for e in status.get("errors") or [] if isinstance(e.get("code"), int))
        log.warning("Réponse WhatsApp non livrée, code Meta : %s", codes or "inconnu")
    elif status.get("status") in ("sent", "delivered", "read"):
        log.info("Réponse WhatsApp : %s", status["status"])


def format_reply(message):
    if message["error"]:
        return f"Je n’ai pas pu traiter la demande. {message['error']}"
    result = message["result"]
    lines = []
    if result["severity"]:
        lines += [f"{result['category_label']} · gravité proposée : {result['severity']['label'].lower()} (à confirmer par un analyste)", ""]
    lines.append(result["answer"])
    if result["sources"]:
        lines += ["", "Sources :"] + [f"{s['number']}. {s['title']}" + (f", p. {s['page']}" if s["page"] else "") for s in result["sources"]]
    if result["uncertainties"]:
        lines += ["", "À vérifier : " + " ".join(result["uncertainties"])]
    if result["incident"]:
        lines += ["", "Pour le signaler à l’équipe sécurité, répondez : SIGNALER"]
    return "\n".join(lines)


def handle(path, payload, client, jobs, report):
    """report(token, uid) → identifiant du brouillon créé depuis la dernière réponse, ou None."""
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value") or {}
            if str((value.get("metadata") or {}).get("phone_number_id")) != client.config["PHONE_NUMBER_ID"]:
                continue
            for status in value.get("statuses", []):
                _log_status(status)
            for message in value.get("messages", []):
                if message.get("id") and message.get("from") and _first_delivery(path, message["id"]):
                    try:
                        _handle_message(path, message, client, jobs, report)
                    except (httpx.HTTPError, ValueError, PermissionError, KeyError) as exc:
                        log.warning("Message WhatsApp ignoré : %s", reason(exc))


def _answer(client, phone, outcome):
    """Le texte reste disponible même si la lecture ou l’envoi du vocal échoue."""
    client.send(phone, format_reply(outcome))
    if outcome["error"] or not outcome["result"]:
        return
    try:
        sound = synthesize(spoken_text(outcome["result"]))
        if sound:
            client.send_voice(phone, sound)
    except (httpx.HTTPError, OSError, RuntimeError, ValueError, ImportError) as exc:
        log.warning("Réponse vocale WhatsApp indisponible : %s", reason(exc))


def _handle_message(path, message, client, jobs, report):
    phone, kind = message["from"], message.get("type")
    text = ((message.get("text") or {}).get("body") or (message.get("image") or {}).get("caption") or "").strip()[:2000]
    code = CODE.match(text)
    if code:
        client.send(phone, "Compte lié. Décrivez votre problème ou envoyez une capture. " + NOTICE if link(path, phone, code[1])
                    else "Code inconnu ou expiré. Créez-en un nouveau dans l’application web.")
        return
    uid = _linked_uid(path, phone)
    if not uid:
        client.send(phone, HELP)
        return
    if text.upper() == "SIGNALER":
        draft = report(open_session(path, uid, 60), uid)
        client.send(phone, "Signalement transmis. Un analyste va le relire avant de créer le ticket." if draft
                    else "Rien à signaler : décrivez d’abord le problème, ou ce signalement est déjà transmis.")
        return
    if kind == "audio":
        try:
            text = transcribe(client.media(message["audio"]["id"]))
        except (ValueError, RuntimeError) as exc:
            client.send(phone, str(exc))
            return
    if kind not in ("text", "image", "audio") or (kind == "text" and not text):
        client.send(phone, "Envoyez un texte, un message vocal ou une capture d’écran. Pour un fichier .eml, utilisez l’application web.")
        return
    try:
        photo = clean_image(client.media(message["image"]["id"])) if kind == "image" else None
    except ValueError as exc:
        client.send(phone, str(exc))
        return
    question = text or "Que montre cette capture et que dois-je faire ?"
    token = open_session(path, uid, 3600)
    authorize(path, token, "session")
    identifier = store.add(path, uid, {"question": question, "attachments": ["capture"] if photo else [], "channel": "whatsapp"})
    client.send(phone, HEARD.format(text) if kind == "audio" else "Demande reçue. L’analyse peut prendre quelques minutes.")
    jobs.submit(identifier, token, question, None, photo, lambda outcome: _answer(client, phone, outcome))
