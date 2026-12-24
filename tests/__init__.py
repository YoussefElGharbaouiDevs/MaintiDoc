"""Clé de test hors Windows, où DPAPI n’existe pas : les suites tournent sans configuration, en CI par exemple."""
import os

os.environ["CYBERSEC_ENV_FILE"] = os.devnull  # Le .env du poste, et sa clé d’API, restent hors des tests.
for name in ("GROQ_API_KEY", "GEMINI_API_KEY"):
    os.environ.pop(name, None)

if os.name != "nt" and not (os.getenv("CYBERSEC_DATA_KEY") or os.getenv("MAINTIDOC_DATA_KEY")):
    from cryptography.fernet import Fernet
    os.environ["CYBERSEC_DATA_KEY"] = Fernet.generate_key().decode()
