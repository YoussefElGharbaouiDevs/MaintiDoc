"""API FastAPI et interface React. Lancer : python -m cybersecassist.api"""
import json
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from cybersecassist.agent import speech, tickets
from cybersecassist.agent.assistant import Assistant
from cybersecassist.analysis.email import MAX_BYTES as MAX_EMAIL
from cybersecassist.analysis.severity import CATEGORIES, IMPACTS, LEVEL_LABELS, SCOPES
from cybersecassist.api import store
from cybersecassist.api.images import MAX_BYTES as MAX_IMAGE, clean_image
from cybersecassist.api.jobs import Jobs
from cybersecassist.channels import telegram, whatsapp
from cybersecassist.channels.whatsapp_calls import IncomingCalls
from cybersecassist.domain import load_domain
from cybersecassist.knowledge.hybrid import CORPUS_COLLECTION, PUBLIC_GROUP, CorpusIndex
from cybersecassist.knowledge.ingest import ingested_dir
from cybersecassist.security import signup
from cybersecassist.security.accounts import ANALYST, ROLES, authorize, login_user, logout
from cybersecassist.security.vault import cipher
from cybersecassist.services.incidents import store as incidents
from cybersecassist.settings import BASE_RERANKER, data_dir, data_warning, destinations, env, providers, qdrant_url, reranker_label, speech_model
from cybersecassist.threat import snapshots

COOKIE = "cybersecassist_session"
DIST = Path(__file__).resolve().parent / "static"
MAX_REQUEST = MAX_EMAIL + MAX_IMAGE + 1024**2
POLICY = ("default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self'; script-src 'self'; "
          "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


class Credentials(BaseModel):
    login: str = Field(max_length=64)
    password: str = Field(max_length=256)


class Decision(BaseModel):
    accept: bool
    role: str = "employee"
    group: str = Field(default="", max_length=64)


class DraftEdit(BaseModel):
    title: str | None = Field(default=None, max_length=300)
    description: str | None = Field(default=None, max_length=8000)
    category: str | None = None
    severity: str | None = None


class Approval(BaseModel):
    digest: str = Field(max_length=64)


class Rejection(BaseModel):
    reason: str = Field(max_length=600)


class StatusChange(BaseModel):
    status: str


class CorpusSearch:
    """Ouvre l’index au premier usage : l’application démarre même si le corpus n’est pas encore indexé."""

    def __init__(self):
        self.index = None

    def __call__(self, question, groups, **options):
        self.index = self.index or CorpusIndex(url=qdrant_url())
        if not self.index.db.collection_exists(CORPUS_COLLECTION):
            self.close()
            raise ValueError("Le corpus n’est pas encore indexé. Lancez l’installation (voir README).")
        return self.index.search(question, groups, **options)

    def close(self):
        if self.index:
            self.index.db.close()
            self.index = None


def _hosts():
    """Hôtes acceptés : la machine elle-même et l’adresse publique déclarée. Protège du DNS rebinding."""
    public = urlsplit(env("PUBLIC_URL", "")).hostname
    extra = [h.strip() for h in (env("ALLOWED_HOSTS", "") or "").split(",") if h.strip()]
    return ["localhost", "127.0.0.1", *([public] if public else []), *extra]


def _local(request):
    """Vrai pour une connexion directe depuis cette machine ; un relais ou un tunnel ajoute toujours l’un de ces en-têtes."""
    forwarded = any(h in request.headers for h in ("x-forwarded-for", "forwarded", "x-real-ip", "cf-connecting-ip"))
    return bool(request.client) and request.client.host in ("127.0.0.1", "::1") and not forwarded


def create_app(search=None, assistant=None, whatsapp_transport=None, telegram_transport=None):
    path = data_dir() / "security.sqlite"
    search = search or CorpusSearch()
    assistant = assistant or Assistant(path, search)

    def report_last(token, uid):
        last = next((m for m in store.listing(path, uid, 5) if m["result"] and m["result"]["incident"]), None)
        return report(token, uid, last["id"]) if last and not last["draft_id"] else None

    @asynccontextmanager
    async def lifespan(app):
        cipher(path.parent)  # Sans clé utilisable, l’application s’arrête ici plutôt qu’à la première demande.
        store.interrupt_unfinished(path)
        app.state.jobs = Jobs(path, assistant)
        app.state.calls = IncomingCalls(path, app.state.jobs, whatsapp_transport)
        app.state.telegram = None
        tg_config = telegram.settings()
        if tg_config:
            app.state.telegram = telegram.Poller(path, tg_config, app.state.jobs, report_last, transport=telegram_transport)
            app.state.telegram.start()
        yield
        if app.state.telegram:
            app.state.telegram.close()
        await app.state.calls.close()
        app.state.jobs.close()
        if hasattr(search, "close"):
            search.close()

    app = FastAPI(title="CyberSecAssist", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=_hosts())

    @app.middleware("http")
    async def protect(request, call_next):
        if request.method not in ("GET", "HEAD") and request.url.path.startswith("/api/"):
            # En-tête impossible à poser depuis un autre site sans accord CORS, en plus du cookie SameSite=Strict.
            if request.headers.get("x-requested-with") != "cybersecassist":
                return JSONResponse({"detail": "Requête refusée."}, 403)
        length = request.headers.get("content-length", "0")
        if not length.isdecimal() or int(length) > MAX_REQUEST:
            return JSONResponse({"detail": "Envoi trop volumineux."}, 413)
        if "transfer-encoding" in request.headers or (request.method == "POST" and "content-length" not in request.headers):
            return JSONResponse({"detail": "Taille de l’envoi absente."}, 411)
        response = await call_next(request)
        response.headers.update({"Content-Security-Policy": POLICY, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                                 "X-Frame-Options": "DENY"})
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(PermissionError)
    async def denied(request, exc):
        return JSONResponse({"detail": str(exc)}, 403)

    @app.exception_handler(ValueError)
    async def invalid(request, exc):
        return JSONResponse({"detail": str(exc)[:300]}, 422)

    @app.exception_handler(LookupError)
    async def missing(request, exc):
        return JSONResponse({"detail": str(exc)[:300]}, 404)

    def session(request: Request):
        token = request.cookies.get(COOKIE, "")
        try:
            return token, authorize(path, token, "session")
        except PermissionError as exc:
            raise HTTPException(401, "Session absente ou expirée.") from exc

    def open_cookie(response, token):
        response.set_cookie(COOKIE, token, max_age=8 * 3600, httponly=True, samesite="strict",
                            secure=(env("PUBLIC_URL", "") or "").startswith("https"))

    # -------------------------------------------------------------- comptes

    @app.get("/api/setup")
    def setup(request: Request):
        stage = signup.installation(path)
        return {"stage": stage, "first_account_is_admin": stage == "new" and _local(request), "group": load_domain().default_group}

    @app.post("/api/login")
    def sign_in(body: Credentials, response: Response):
        try:
            open_cookie(response, login_user(path, body.login, body.password))
        except PermissionError as exc:
            raise HTTPException(401, str(exc)) from exc
        return {"ok": True}

    @app.post("/api/signup")
    def sign_up(body: Credentials, request: Request, response: Response):
        ready = signup.register(path, body.login, body.password, local_setup=_local(request))
        if ready:
            open_cookie(response, login_user(path, body.login, body.password))
        return {"ready": ready}

    @app.post("/api/logout")
    def sign_out(response: Response, request: Request):
        logout(path, request.cookies.get(COOKIE, ""))
        response.delete_cookie(COOKIE)
        return {"ok": True}

    @app.get("/api/me")
    def me(request: Request, who=Depends(session)):
        token, user = who
        waiting = signup.pending_requests(path, token)
        tg_config = telegram.settings()
        tg_poller = getattr(request.app.state, "telegram", None)
        tg_bot = (tg_poller.username if tg_poller and tg_poller.username else (tg_config["USERNAME"] if tg_config else ""))
        return {"login": user.login, "role": user.role, "group": user.group, "analyst": user.role == ANALYST, "admin": waiting is not None,
                "waiting_accounts": len(waiting or []),
                "whatsapp": {"enabled": bool(whatsapp.settings()), "phone": whatsapp.linked_phone(path, user.uid)},
                "telegram": {"enabled": bool(tg_config), "chat": telegram.linked_label(path, user.uid), "bot": tg_bot},
                "destinations": destinations(), "data_warning": data_warning(),
                "labels": {"categories": CATEGORIES, "levels": LEVEL_LABELS, "impacts": IMPACTS, "scopes": SCOPES}}

    @app.get("/api/admin/signups")
    def waiting_accounts(who=Depends(session)):
        waiting = signup.pending_requests(path, who[0])
        if waiting is None:
            raise PermissionError("Réservé à l’administrateur.")
        return {"requests": waiting, "roles": ROLES, "group": load_domain().default_group}

    @app.post("/api/admin/signups/{request_id}")
    def decide_account(request_id: str, body: Decision, who=Depends(session)):
        signup.decide(path, who[0], request_id, accept=body.accept, role=body.role, group=body.group or None)
        return {"ok": True}

    # -------------------------------------------------------------- demandes

    @app.post("/api/messages", status_code=202)
    async def ask(request: Request, question: str = Form("", max_length=20000), email: UploadFile | None = File(None),
                  image: UploadFile | None = File(None), who=Depends(session)):
        token, user = who
        question = question.strip()
        content = await email.read(MAX_EMAIL + 1) if email and email.filename else None
        picture = await image.read(MAX_IMAGE + 1) if image and image.filename else None
        if content is not None and len(content) > MAX_EMAIL:
            raise ValueError("L’e-mail dépasse 5 Mio.")
        if content is not None and not email.filename.lower().endswith(".eml"):
            raise ValueError("Joignez l’e-mail au format .eml, ou collez son texte.")
        photo = clean_image(picture) if picture is not None else None
        if not question and not content and not photo:
            raise ValueError("Écrivez une question ou joignez un e-mail ou une capture.")
        question = question or ("Cet e-mail est-il suspect et que dois-je faire ?" if content else "Que montre cette capture et que dois-je faire ?")
        identifier = store.add(path, user.uid, {"question": question, "channel": "web",
                                                "attachments": [n for n, present in ((email and email.filename, content), (image and image.filename, photo)) if present]})
        request.app.state.jobs.submit(identifier, token, question, content, photo)
        return {"id": identifier}

    @app.post("/api/transcriptions")
    def dictate(audio: UploadFile = File(), who=Depends(session)):
        """Rend le texte à la personne, qui le relit avant l’envoi. L’enregistrement n’est pas conservé."""
        try:
            return {"text": speech.transcribe(audio.file.read(speech.MAX_BYTES + 1))}
        except RuntimeError as exc:
            raise HTTPException(503, str(exc)) from exc

    @app.get("/api/messages")
    def messages(who=Depends(session)):
        return {"messages": store.listing(path, who[1].uid)}

    @app.get("/api/messages/{identifier}")
    def message(identifier: str, who=Depends(session)):
        return store.get(path, who[1].uid, identifier)

    @app.delete("/api/messages/{identifier}")
    def forget(identifier: str, who=Depends(session)):
        store.delete(path, who[1].uid, identifier)
        return {"ok": True}

    @app.get("/api/messages/{identifier}/figures/{position}")
    def figure(identifier: str, position: int, who=Depends(session)):
        user = authorize(path, who[0], "document.read")
        result = store.get(path, user.uid, identifier)["result"] or {}
        figures = result.get("figures", [])
        if not 0 <= position < len(figures):
            raise LookupError("Figure introuvable.")
        item = figures[position]
        root = ingested_dir().resolve()
        location = (root / str(item["source_id"]) / "images" / str(item["image"])).resolve()
        if root not in location.parents or not location.is_file():
            raise LookupError("Figure introuvable.")
        if not _figure_allowed(root, item, user.group):
            raise PermissionError("Figure hors de votre périmètre.")
        return FileResponse(location, media_type="image/png")

    def report(token, uid, identifier):
        """Transforme une réponse en brouillon ; une demande ne donne qu’un signalement."""
        current = store.get(path, uid, identifier)
        if not current["result"]:
            raise ValueError("La réponse n’est pas encore prête.")
        if not store.set_draft(path, identifier, "…"):
            raise ValueError("Cette demande est déjà signalée.")
        try:
            draft_id = tickets.open_ticket(path, token, current["result"]["draft"], current["request"].get("channel", "web"))
        except Exception:
            store.clear_draft(path, identifier)
            raise
        with store.database(path) as db:
            db.execute("UPDATE messages SET draft=? WHERE id=?", (draft_id, identifier))
        return draft_id

    @app.post("/api/messages/{identifier}/report")
    def report_message(identifier: str, who=Depends(session)):
        return {"draft_id": report(who[0], who[1].uid, identifier)}

    # -------------------------------------------------------------- tickets

    @app.get("/api/drafts")
    def list_drafts(pending: bool = False, who=Depends(session)):
        return {"drafts": incidents.drafts(path, who[0], only_pending=pending)}

    @app.patch("/api/drafts/{draft_id}")
    def edit_draft(draft_id: str, body: DraftEdit, who=Depends(session)):
        return {"digest": incidents.edit(path, who[0], draft_id, body.model_dump(exclude_none=True))}

    @app.post("/api/drafts/{draft_id}/approve")
    def approve_draft(draft_id: str, body: Approval, who=Depends(session)):
        return tickets.approve_ticket(path, who[0], draft_id, body.digest)

    @app.post("/api/drafts/{draft_id}/reject")
    def reject_draft(draft_id: str, body: Rejection, who=Depends(session)):
        tickets.reject_ticket(path, who[0], draft_id, body.reason)
        return {"ok": True}

    @app.get("/api/incidents")
    def list_incidents(who=Depends(session)):
        return {"incidents": incidents.incidents(path, who[0], limit=100), "statuses": incidents.STATUSES}

    @app.patch("/api/incidents/{incident_id}")
    def change_status(incident_id: str, body: StatusChange, who=Depends(session)):
        incidents.set_status(path, who[0], incident_id, body.status)
        return {"ok": True}

    @app.get("/api/status")
    def status(who=Depends(session)):
        return {"models": [{"model": p.model, "host": p.label} for p in providers()],
                "speech": [{"model": speech_model() if p.name == "groq" else p.model, "host": p.label} for p in providers()], "reranker": reranker_label(),
                "reranker_is_original": reranker_label() == BASE_RERANKER, "feeds": snapshots.status()}

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    # -------------------------------------------------------------- Telegram

    @app.post("/api/telegram/code")
    def telegram_code(who=Depends(session)):
        if not telegram.settings():
            raise ValueError("Telegram n’est pas configuré sur ce serveur.")
        return {"code": telegram.new_code(path, who[1].uid), "minutes": store.CODE_SECONDS // 60}

    @app.delete("/api/telegram")
    def telegram_unlink(who=Depends(session)):
        telegram.unlink(path, who[1].uid)
        return {"ok": True}

    # -------------------------------------------------------------- WhatsApp

    @app.post("/api/whatsapp/code")
    def whatsapp_code(who=Depends(session)):
        if not whatsapp.settings():
            raise ValueError("WhatsApp n’est pas configuré sur ce serveur.")
        return {"code": whatsapp.new_code(path, who[1].uid), "minutes": store.CODE_SECONDS // 60}

    @app.delete("/api/whatsapp")
    def whatsapp_unlink(who=Depends(session)):
        whatsapp.unlink(path, who[1].uid)
        return {"ok": True}

    @app.get("/channels/whatsapp/webhook")
    def whatsapp_verify(request: Request):
        # Meta vérifie l'adresse indépendamment de la durée de vie du jeton d'envoi.
        expected, query = os.getenv("WHATSAPP_VERIFY_TOKEN"), request.query_params
        if not expected or query.get("hub.mode") != "subscribe" or not secrets.compare_digest(
                query.get("hub.verify_token", "").encode(), expected.encode()):
            raise HTTPException(403, "Refusé.")
        return PlainTextResponse(query.get("hub.challenge", "")[:200])

    @app.post("/channels/whatsapp/webhook")
    async def whatsapp_receive(request: Request, background: BackgroundTasks):
        config, body = whatsapp.settings(), await request.body()
        if not config or not whatsapp.valid_signature(body, request.headers.get("x-hub-signature-256"), config["APP_SECRET"]):
            raise HTTPException(403, "Signature refusée.")
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            raise HTTPException(400, "JSON invalide.") from exc

        request.app.state.calls.receive(payload, config)
        background.add_task(whatsapp.handle, path, payload, whatsapp.Client(config, whatsapp_transport), request.app.state.jobs, report_last)
        return {"ok": True}

    if (DIST / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

        @app.get("/{anything:path}", include_in_schema=False)
        def interface(anything: str):
            if anything.startswith(("api/", "channels/")):
                raise HTTPException(404, "Introuvable.")
            return FileResponse(DIST / "index.html", headers={"Cache-Control": "no-cache"})
    return app


def _figure_allowed(root, item, group):
    with open(root / item["source_id"] / "chunks.jsonl", encoding="utf-8") as chunks:
        for line in chunks:
            chunk = json.loads(line)
            if chunk["id"] == item["id"]:
                return bool({group, PUBLIC_GROUP} & set(chunk["groups"]))
    return False


def main():
    import uvicorn
    # L’adresse des clients vient de la connexion elle-même : aucun en-tête de relais n’est cru.
    # Le challenge Meta contient le jeton de vérification dans l'URL.
    uvicorn.run(create_app(), host=env("HOST", "127.0.0.1"), port=int(env("PORT", "8000")),
                proxy_headers=False, server_header=False, access_log=False)
