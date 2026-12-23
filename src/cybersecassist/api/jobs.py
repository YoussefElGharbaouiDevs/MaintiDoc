"""File de traitement : une génération à la fois, comme l’exige un poste sans grand GPU."""
import logging
from concurrent.futures import ThreadPoolExecutor

from cybersecassist.api import store

log = logging.getLogger("cybersecassist")
WAITING_LIMIT = 20
EXPLAINED = (PermissionError, TimeoutError, ValueError, RuntimeError)


def explain(exc):
    """Message utile sans détail interne ; le détail va au journal du serveur, sans le contenu de la demande."""
    if isinstance(exc, TimeoutError):
        return "Le délai de calcul est dépassé. Réessayez avec une question plus courte ou sans capture."
    if isinstance(exc, ConnectionError) or type(exc).__module__.startswith(("httpx", "httpcore")):
        if _provider() in ("gemini", "groq"):
            return "L’API du modèle ne répond pas. Vérifiez votre connexion et vos clés API."
        return "Le modèle local ne répond pas. Vérifiez qu’Ollama est démarré."
    if type(exc).__module__.startswith("ollama"):
        return "Le modèle local n’est pas disponible. Installez-le avec : ollama pull " + _model()
    if isinstance(exc, EXPLAINED):
        return str(exc)[:300] or "Traitement impossible."
    return "Erreur interne pendant le traitement."


def _provider():
    from cybersecassist.settings import llm_provider
    return llm_provider()


def _model():
    from cybersecassist.settings import model_name
    return model_name()


class Jobs:
    def __init__(self, path, assistant):
        self.path, self.assistant = path, assistant
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="assistant")
        self.waiting = 0

    def submit(self, identifier, actor, question, email, photo, done=lambda message: None):
        if self.waiting >= WAITING_LIMIT:
            error = "Trop de demandes en attente. Réessayez dans quelques minutes."
            store.finish(self.path, identifier, error=error)
            self._notify(identifier, done, {"result": None, "error": error})
            return None
        self.waiting += 1
        return self.pool.submit(self._run, identifier, actor, question, email, photo, done)

    def _run(self, identifier, actor, question, email, photo, done):
        result = error = None
        try:
            result = self.assistant.answer(actor, question, email, photo, lambda stage: store.set_stage(self.path, identifier, stage))
        except Exception as exc:
            log.warning("Demande %s interrompue : %s", identifier, type(exc).__name__)
            error = explain(exc)
        finally:
            self.waiting -= 1
        store.finish(self.path, identifier, result, error)
        self._notify(identifier, done, {"result": result, "error": error})

    @staticmethod
    def _notify(identifier, done, outcome):
        try:
            done(outcome)
        except Exception as exc:
            log.warning("Réponse %s non transmise : %s", identifier, type(exc).__name__)

    def close(self):
        self.pool.shutdown(wait=True, cancel_futures=True)
