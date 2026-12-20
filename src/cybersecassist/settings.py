"""Chemins du projet et variables d’environnement, lus en un seul endroit."""
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PROJECT_ROOT / "config"
PROMPT_DIR = PROJECT_ROOT / "prompts"
CORPUS_MANIFEST = PROJECT_ROOT / "corpus" / "manifest.yaml"
DEFAULT_DOMAIN_FILE = CONFIG_DIR / "domains" / "cybersec.yaml"
TESSDATA_DIR = PROJECT_ROOT / "data" / "tessdata"
PREFIX, LEGACY_PREFIX = "CYBERSEC_", "MAINTIDOC_"
DEFAULT_MODEL = "qwen3.5:4b"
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


def corpus_dir():
    return data_dir() / "corpus"


def model_name():
    return env("MODEL", DEFAULT_MODEL)


def reranker_name():
    """CYBERSEC_RERANKER, sinon le reranker affiné s’il est présent, sinon le modèle d’origine."""
    finetuned = data_dir() / "models" / FINETUNED_RERANKER
    return env("RERANKER") or (str(finetuned) if (finetuned / "config.json").exists() else BASE_RERANKER)


def ollama_host():
    """Serveur Ollama : local par défaut ; un serveur distant doit rester sur un réseau privé (Ollama n’a pas d’authentification)."""
    return env("OLLAMA_HOST", DEFAULT_OLLAMA_HOST)
