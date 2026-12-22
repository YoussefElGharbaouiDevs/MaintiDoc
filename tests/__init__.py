"""Clé de test hors Windows, où DPAPI n’existe pas : les suites tournent sans configuration, en CI par exemple."""
import os

if os.name != "nt" and not (os.getenv("CYBERSEC_DATA_KEY") or os.getenv("MAINTIDOC_DATA_KEY")):
    from cryptography.fernet import Fernet
    os.environ["CYBERSEC_DATA_KEY"] = Fernet.generate_key().decode()
