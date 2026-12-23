"""Chemins du projet et variables d’environnement, lus en un seul endroit."""
import os
from pathlib import Path
from urllib.parse import urlsplit

# Dépôt cloné : fichiers à la racine. Installation normale : copies incluses dans le paquet (voir pyproject.toml).
_CHECKOUT = Path(__file__).resolve().parents[2]
_IN_CHECKOUT = (_CHECKOUT / "config" / "domains").is_dir()
PROJECT_ROOT = _CHECKOUT if _IN_CHECKOUT else Path.cwd()
_ASSETS = _CHECKOUT if _IN_CHECKOUT else Path(__file__).resolve().parent / "_assets"
CONFIG_DIR = _ASSETS / "config"
PROMPT_DIR = _ASSETS / "prompts"
CORPUS_MANIFEST = _ASSETS / "corpus" / "manifest.yaml"
DEFAULT_DOMAIN_FILE = CONFIG_DIR / "domains" / "cybersec.yaml"
PREFIX, LEGACY_PREFIX = "CYBERSEC_", "MAINTIDOC_"
DEFAULT_MODEL = "qwen3.5:4b"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GROQ_MODEL = "qwen/qwen3.8-27b"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_GROQ_BASE_URL = "https://api.groq.com/openai/v1"
BASE_RERANKER = "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1"
FINETUNED_RERANKER = "reranker-rr1-20261219T165929Z"  # Dossier de data/models/ retenu après évaluation (§12).
DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"


def env(name, default=None):
    """CYBERSEC_<name>, ou l’ancien MAINTIDOC_<name> pendant la transition."""
    return os.getenv(PREFIX + name) or os.getenv(LEGACY_PREFIX + name) or default


def data_dir():
    return Path(env("DATA_DIR", PROJECT_ROOT / "data")).resolve()


def domain_file():
    return Path(env("DOMAIN", DEFAULT_DOMAIN_FILE)).resolve()


def use_local_models():
    """Un seul dossier de poids pour l’indexation, l’application et l’évaluation : évite un second téléchargement de 6 Go."""
    os.environ.setdefault("HF_HOME", str(data_dir() / "huggingface"))


def corpus_dir():
    return data_dir() / "corpus"


def tessdata_dir():
    return data_dir() / "tessdata"


def model_name():
    return env("MODEL", DEFAULT_MODEL)


def gemini_api_key():
    return os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""


def groq_api_key():
    return os.getenv("GROQ_API_KEY") or ""


def gemini_model():
    return env("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)


def groq_model():
    return env("GROQ_MODEL", DEFAULT_GROQ_MODEL)


def gemini_base_url():
    return env("GEMINI_BASE_URL", DEFAULT_GEMINI_BASE_URL).rstrip("/")


def groq_base_url():
    return env("GROQ_BASE_URL", DEFAULT_GROQ_BASE_URL).rstrip("/")


def llm_provider():
    """Fournisseur LLM : CYBERSEC_LLM_PROVIDER, sinon gemini si clé présente, sinon groq, sinon ollama."""
    explicit = (env("LLM_PROVIDER", "") or "").strip().lower()
    if explicit in {"gemini", "groq", "ollama"}:
        return explicit
    if gemini_api_key():
        return "gemini"
    if groq_api_key():
        return "groq"
    return "ollama"


def active_model_label():
    """Nom affiché dans /api/status et enregistré avec chaque réponse."""
    provider = llm_provider()
    if provider == "gemini":
        fallbacks = [groq_model(), model_name()] if groq_api_key() else [model_name()]
        return f"{gemini_model()} (repli : {', '.join(fallbacks)})"
    if provider == "groq":
        return f"{groq_model()} (repli : {model_name()})"
    return model_name()


def reranker_name():
    """CYBERSEC_RERANKER, sinon le reranker affiné s’il est présent, sinon le modèle d’origine."""
    finetuned = data_dir() / "models" / FINETUNED_RERANKER
    return env("RERANKER") or (str(finetuned) if (finetuned / "config.json").exists() else BASE_RERANKER)


def reranker_label():
    """Nom court affiché et enregistré avec chaque réponse."""
    name = reranker_name()
    return name if name == BASE_RERANKER else Path(name).name


def qdrant_url():
    """Serveur Qdrant facultatif ; HTTPS exigé hors de la machine, car la clé d’API et les données y circulent."""
    url = os.getenv("QDRANT_URL")
    host = urlsplit(url).hostname or "" if url else ""
    # Un nom sans point (« qdrant ») n’existe que sur un réseau privé, comme celui de Docker Compose.
    if url and host not in {"localhost", "127.0.0.1", "::1"} and "." in host and urlsplit(url).scheme != "https":
        raise ValueError("La connexion à un serveur Qdrant distant exige HTTPS.")
    return url


def ollama_host():
    """Serveur Ollama : local par défaut ; un serveur distant doit rester sur un réseau privé (Ollama n’a pas d’authentification)."""
    return env("OLLAMA_HOST", DEFAULT_OLLAMA_HOST)
