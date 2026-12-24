"""Chemins du projet et variables d’environnement, lus en un seul endroit."""
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values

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
DEFAULT_MODEL = "qwen/qwen3.8-27b"  # Poids ouverts, lit les images ; hébergé par Groq.
DEFAULT_API_URL = "https://api.groq.com/openai/v1"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"  # Poids fermés ; version stable, raisonnement minimal par défaut.
DEFAULT_SPEECH_MODEL = "whisper-large-v3"  # Poids ouverts ; transcrit les questions orales, chez Groq.
GEMINI_API_URL = "https://generativelanguage.googleapis.com/v1beta/openai"  # Même format de requête que Groq.
DEFAULT_PROVIDERS = "groq,gemini"
BASE_RERANKER = "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1"
FINETUNED_RERANKER = "reranker-rr1-20261219T165929Z"  # Dossier de data/models/ retenu après évaluation (§12).


def load_env_file(path):
    """Complète l’environnement avec le fichier .env. Une variable déjà définie garde sa valeur ; une ligne vide est ignorée."""
    for name, value in dotenv_values(path).items():
        if value and not os.getenv(name):
            os.environ[name] = value


# Chargé ici pour que l’application, l’indexation et les autres commandes utilisent les mêmes réglages.
load_env_file(os.getenv(PREFIX + "ENV_FILE") or PROJECT_ROOT / ".env")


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


def speech_model():
    return env("SPEECH_MODEL", DEFAULT_SPEECH_MODEL)


def api_url():
    """Adresse compatible avec l’API de Groq ; HTTPS exigé hors de la machine, car la clé et les demandes y circulent."""
    url = env("API_URL", DEFAULT_API_URL).rstrip("/")
    if urlsplit(url).scheme != "https" and urlsplit(url).hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("L’adresse de l’API du modèle doit utiliser HTTPS.")
    return url


@dataclass(frozen=True)
class Provider:
    """Un service qui héberge un modèle. La clé n’apparaît pas quand l’objet est affiché."""
    name: str
    label: str
    key_name: str
    model_setting: str
    url: str
    model: str
    key: str = field(repr=False)


def providers():
    """Services dont la clé est présente, dans l’ordre d’essai de CYBERSEC_PROVIDERS. Un service absent de la liste ne reçoit rien."""
    names = [n.strip().lower() for n in env("PROVIDERS", DEFAULT_PROVIDERS).split(",") if n.strip()]
    if unknown := set(names) - {"groq", "gemini"}:
        raise ValueError(f"CYBERSEC_PROVIDERS : service inconnu ({', '.join(sorted(unknown))}). Choix possibles : groq, gemini.")
    known = {"groq": lambda key: Provider("groq", "Groq", "GROQ_API_KEY", "CYBERSEC_MODEL", api_url(), model_name(), key),
             "gemini": lambda key: Provider("gemini", "Google (Gemini)", "GEMINI_API_KEY", "CYBERSEC_GEMINI_MODEL", GEMINI_API_URL,
                                            env("GEMINI_MODEL", DEFAULT_GEMINI_MODEL), key)}
    keys = {name: (os.getenv(f"{name.upper()}_API_KEY") or "").strip() for name in known}
    return [known[name](keys[name]) for name in dict.fromkeys(names) if keys[name]]


def destinations():
    """Services qui peuvent recevoir une demande, tels qu’annoncés aux utilisateurs."""
    return " ou ".join(p.label for p in providers()) or "Groq"


def data_warning():
    """Conditions de Google lues le 2026-12-24 : l’offre gratuite sert à améliorer ses produits, avec relecture humaine possible."""
    return ("Avec l’offre gratuite de Gemini, Google peut réutiliser les demandes et les faire relire par des personnes."
            if any(p.name == "gemini" for p in providers()) else "")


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
