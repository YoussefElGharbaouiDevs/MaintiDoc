"""Canal Telegram Bot API : long polling sans tunnel ni webhook, liaison par code à usage unique.

L’approbation d’un ticket reste dans l’application web. Un message sans compte lié n’est jamais transmis au modèle.
"""
import hashlib
import logging
import os
import re
import secrets
import threading
import time
from pathlib import Path

import httpx

from cybersecassist.agent.reading import spoken_text, synthesize
from cybersecassist.agent.speech import MAX_SECONDS, transcribe
from cybersecassist.api import store
from cybersecassist.api.images import MAX_BYTES, clean_image
from cybersecassist.channels.whatsapp import ALPHABET, HEARD, format_reply
from cybersecassist.security.accounts import authorize, fingerprint, open_session
from cybersecassist.security.vault import seal, unseal
from cybersecassist.settings import data_warning, destinations

log = logging.getLogger("cybersecassist")
API = "https://api.telegram.org"
MAX_TEXT = 4000
CODE = re.compile(r"^\s*(?:/link|lier|link)\s+([A-Z0-9]{8})\s*$", re.I)
NOTICE = f"Les messages passent par les serveurs de Telegram, puis de {destinations()} (modèle) : n’envoyez ni mot de passe ni donnée confidentielle. {data_warning()}".strip()
HELP = ("Ce compte Telegram n’est pas lié à un compte CyberSecAssist. Dans l’application web, ouvrez Réglages › Telegram, "
        "puis envoyez ici le code affiché, par exemple : LIER ABCD2345. " + NOTICE)


def settings():
    """Lit TELEGRAM_BOT_TOKEN dans l’environnement. Le canal reste fermé tant qu’il est absent."""
    token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    if not token:
        return None
    username = (os.getenv("TELEGRAM_BOT_USERNAME") or "").strip().lstrip("@")
    return {"TOKEN": token, "USERNAME": username}


def _chat_key(chat_id):
    return hashlib.sha256(f"telegram:{chat_id}".encode()).hexdigest()


def _chunks(text, limit=MAX_TEXT):
    text = (text or "").strip() or "…"
    parts = []
    while len(text) > limit:
        cut = text.rfind("\n", 0, limit)
        if cut < limit // 2:
            cut = limit
        parts.append(text[:cut].rstrip())
        text = text[cut:].lstrip()
    parts.append(text)
    return parts


# ---------------------------------------------------------------- liaison

def new_code(path, uid):
    code = "".join(secrets.choice(ALPHABET) for _ in range(8))
    with store.database(path) as db:
        db.execute("DELETE FROM telegram_codes WHERE uid=? OR expires<?", (uid, int(time.time())))
        db.execute("INSERT INTO telegram_codes VALUES(?,?,?)", (fingerprint(code), uid, int(time.time()) + store.CODE_SECONDS))
    return code


def link(path, chat_id, code, label=""):
    shown = (label or str(chat_id))[:64]
    with store.database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT uid FROM telegram_codes WHERE code=? AND expires>?",
                         (fingerprint(code.upper()), int(time.time()))).fetchone()
        if not row:
            return False
        db.execute("DELETE FROM telegram_codes WHERE uid=?", (row["uid"],))
        db.execute("DELETE FROM telegram_links WHERE uid=?", (row["uid"],))
        db.execute("INSERT OR REPLACE INTO telegram_links VALUES(?,?,?,?)",
                   (_chat_key(chat_id), row["uid"], int(time.time()), seal(Path(path).parent, shown.encode())))
    return True


def linked_label(path, uid):
    with store.database(path) as db:
        row = db.execute("SELECT sealed FROM telegram_links WHERE uid=?", (uid,)).fetchone()
    return unseal(Path(path).parent, row["sealed"], legacy=False).decode() if row else None


def unlink(path, uid):
    with store.database(path) as db:
        db.execute("DELETE FROM telegram_links WHERE uid=?", (uid,))


def _unlink_chat(path, chat_id):
    with store.database(path) as db:
        db.execute("DELETE FROM telegram_links WHERE chat=?", (_chat_key(chat_id),))


def _linked_uid(path, chat_id):
    with store.database(path) as db:
        row = db.execute("SELECT uid FROM telegram_links WHERE chat=?", (_chat_key(chat_id),)).fetchone()
    return row["uid"] if row else None


def _first_delivery(path, update_id):
    with store.database(path) as db:
        db.execute("DELETE FROM deliveries WHERE received<?", (int(time.time()) - 7 * 86400,))
        return bool(db.execute("INSERT OR IGNORE INTO deliveries VALUES(?,?)",
                               (fingerprint(f"tg:{update_id}"), int(time.time()))).rowcount)


# ---------------------------------------------------------------- client API

class Client:
    """Seule destination réseau : api.telegram.org. Ne jamais journaliser le token ni les URL qui le contiennent."""

    def __init__(self, config, transport=None):
        self.config = config
        self.http = httpx.Client(timeout=35, transport=transport)

    def _url(self, method):
        return f"{API}/bot{self.config['TOKEN']}/{method}"

    def _call(self, method, json=None, timeout=35):
        response = self.http.post(self._url(method), json=json or {}, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        if not data.get("ok"):
            raise RuntimeError(f"Erreur Telegram ({method}).")
        return data.get("result")

    def get_me(self):
        return self._call("getMe", timeout=15)

    def get_updates(self, offset=None, timeout=20):
        payload = {"timeout": timeout, "allowed_updates": ["message"]}
        if offset is not None:
            payload["offset"] = offset
        return self._call("getUpdates", payload, timeout=timeout + 15)

    def send(self, chat_id, text):
        for chunk in _chunks(text):
            self._call("sendMessage", {
                "chat_id": chat_id,
                "text": chunk,
                "link_preview_options": {"is_disabled": True},
            })

    def send_voice(self, chat_id, sound):
        self.http.post(self._url("sendVoice"), data={"chat_id": str(chat_id)}, files={"voice": ("reponse.ogg", sound, "audio/ogg")}).raise_for_status()

    def file_bytes(self, file_id):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", file_id or ""):
            raise ValueError("Fichier inconnu.")
        info = self._call("getFile", {"file_id": file_id})
        if int(info.get("file_size") or 0) > MAX_BYTES:
            raise ValueError("Fichier trop volumineux.")
        file_path = info.get("file_path") or ""
        if not file_path or ".." in file_path or file_path.startswith("/"):
            raise ValueError("Chemin de fichier refusé.")
        response = self.http.get(f"{API}/file/bot{self.config['TOKEN']}/{file_path}", timeout=30)
        response.raise_for_status()
        if len(response.content) > MAX_BYTES:
            raise ValueError("Fichier trop volumineux.")
        return response.content

    def close(self):
        self.http.close()


# ---------------------------------------------------------------- messages

def handle_update(path, update, client, jobs, report):
    """Traite une mise à jour Telegram. report(token, uid) -> identifiant du brouillon ou None."""
    update_id = update.get("update_id")
    message = update.get("message")
    if update_id is None or not message or not message.get("chat"):
        return
    if not _first_delivery(path, update_id):
        return
    try:
        _handle_message(path, message, client, jobs, report)
    except (httpx.HTTPError, ValueError, PermissionError, KeyError, RuntimeError) as exc:
        log.warning("Message Telegram ignoré : %s", type(exc).__name__)


def _answer(client, chat_id, outcome, aloud):
    """La réponse écrite d’abord : elle contient les sources et arrive même si la voix échoue."""
    client.send(chat_id, format_reply(outcome))
    if aloud and outcome["result"] and (sound := synthesize(spoken_text(outcome["result"]))):
        client.send_voice(chat_id, sound)


def _handle_message(path, message, client, jobs, report):
    chat = message["chat"]
    chat_id = chat["id"]
    if chat.get("type") not in (None, "private"):
        return  # Évite d’exposer des réponses de sécurité dans un groupe partagé.
    text = (message.get("text") or message.get("caption") or "").strip()[:2000]
    code = CODE.match(text)
    if code:
        sender = message.get("from") or {}
        label = f"@{sender['username']}" if sender.get("username") else (sender.get("first_name") or str(chat_id))
        if link(path, chat_id, code[1], label):
            client.send(chat_id, "Compte lié. Posez une question, par écrit ou par message vocal, ou envoyez une capture d’écran. " + NOTICE)
        else:
            client.send(chat_id, "Code inconnu ou expiré. Créez-en un nouveau dans l’application web (Réglages › Telegram).")
        return
    uid = _linked_uid(path, chat_id)
    if text.lower().startswith("/start"):
        if uid:
            client.send(chat_id, "Votre compte est déjà lié. Envoyez une question ou une capture d’écran.")
        else:
            client.send(chat_id, HELP)
        return
    if not uid:
        client.send(chat_id, HELP)
        return
    command = text.split()[0].lower() if text else ""
    if command in ("/unlink", "dissocier"):
        _unlink_chat(path, chat_id)
        client.send(chat_id, "Compte Telegram dissocié.")
        return
    if command in ("/report", "signaler"):
        draft = report(open_session(path, uid, 60), uid)
        client.send(chat_id, "Signalement transmis. Un analyste va le relire avant de créer le ticket." if draft
                    else "Rien à signaler : décrivez d’abord le problème, ou ce signalement est déjà transmis.")
        return
    photos, voice = message.get("photo") or [], message.get("voice")
    if voice:
        try:
            if voice.get("duration", 0) > MAX_SECONDS:
                raise ValueError("Le message vocal dépasse 2 minutes.")
            text = transcribe(client.file_bytes(voice["file_id"]))
        except (ValueError, RuntimeError) as exc:
            client.send(chat_id, str(exc))
            return
    if not photos and not text:
        client.send(chat_id, "Envoyez un texte, un message vocal ou une capture d’écran. Pour un fichier .eml, utilisez l’application web.")
        return
    photo = None
    if photos:
        try:
            largest = max(photos, key=lambda p: (p.get("width", 0) * p.get("height", 0), p.get("file_size", 0)))
            photo = clean_image(client.file_bytes(largest["file_id"]))
        except ValueError as exc:
            client.send(chat_id, str(exc))
            return
    question = text or "Que montre cette capture et que dois-je faire ?"
    token = open_session(path, uid, 3600)
    authorize(path, token, "session")
    identifier = store.add(path, uid, {"question": question, "attachments": ["capture"] if photo else [], "channel": "telegram"})
    client.send(chat_id, HEARD.format(text) if voice else "Demande reçue. L’analyse est en cours…")
    jobs.submit(identifier, token, question, None, photo, lambda outcome: _answer(client, chat_id, outcome, bool(voice)))


# ---------------------------------------------------------------- polling

class Poller:
    """Boucle getUpdates en tâche de fond : aucun tunnel ni webhook nécessaire."""

    def __init__(self, path, config, jobs, report, transport=None):
        self.path, self.config, self.jobs, self.report = path, config, jobs, report
        self.client = Client(config, transport=transport)
        self.stop_event = threading.Event()
        self.username = config.get("USERNAME") or ""
        self.thread = threading.Thread(target=self._run, name="telegram-poller", daemon=True)

    def start(self):
        self.thread.start()

    def _run(self):
        if not self.username:
            try:
                self.username = (self.client.get_me() or {}).get("username") or ""
            except Exception as exc:
                log.warning("Telegram getMe indisponible : %s", type(exc).__name__)
        if self.username:
            log.info("Canal Telegram actif : @%s", self.username)
        offset = None
        while not self.stop_event.is_set():
            try:
                updates = self.client.get_updates(offset=offset, timeout=20)
                for update in updates or []:
                    offset = update["update_id"] + 1
                    handle_update(self.path, update, self.client, self.jobs, self.report)
            except Exception as exc:
                if self.stop_event.is_set():
                    break
                log.warning("Telegram polling interrompu : %s", type(exc).__name__)
                self.stop_event.wait(3)

    def close(self):
        self.stop_event.set()
        self.client.close()
        self.thread.join(timeout=2)
