"""Chiffrement des contenus persistants, clé externe ou protégée par Windows."""
import os
import sqlite3
from contextlib import closing
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from cybersecassist.settings import env

PREFIX = b"MD-FERNET-1:"
WRONG_KEY = ("Ces données ont été chiffrées avec une autre clé (autre PC, autre compte Windows ou autre CYBERSEC_DATA_KEY). "
             "Restaurer la clé d’origine, ou relancer « python -m cybersecassist.knowledge.hybrid sync » pour réindexer le corpus.")


class WrongKeyError(RuntimeError):
    """Contenu illisible avec la clé active."""

    def __init__(self, message=WRONG_KEY):
        super().__init__(message)


@lru_cache(maxsize=16)
def cipher(directory):
    external_key = env("DATA_KEY")
    if external_key:
        return Fernet(external_key.encode("ascii"))
    if os.name != "nt":
        raise RuntimeError("Configurez CYBERSEC_DATA_KEY dans le gestionnaire de secrets.")
    import win32crypt
    path = Path(directory)
    path.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path / "vault.sqlite", timeout=15)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS vault (id INTEGER PRIMARY KEY, protected BLOB NOT NULL)")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT protected FROM vault WHERE id=1").fetchone()
        if row:
            try:
                _, key = win32crypt.CryptUnprotectData(row[0], None, None, None, 1)
            except Exception as exc:  # pywintypes.error : clé DPAPI d’un autre compte Windows.
                raise WrongKeyError(f"{path / 'vault.sqlite'} appartient à un autre compte Windows. Le déplacer hors du "
                                    "dossier de données pour créer une nouvelle clé, puis réindexer le corpus.") from exc
        else:
            key = Fernet.generate_key()
            protected = win32crypt.CryptProtectData(key, "CyberSecAssist", None, None, None, 1)
            db.execute("INSERT INTO vault VALUES(1,?)", (protected,))
    return Fernet(key)


def seal(directory, data):
    return PREFIX + cipher(directory).encrypt(data)


def unseal(directory, data, *, legacy=True):
    # Les archives des parties 1–4 restent lisibles après attribution de leurs droits.
    if isinstance(data, str):
        data = data.encode()
    if data.startswith(PREFIX):
        try:
            return cipher(directory).decrypt(data[len(PREFIX):])
        except InvalidToken as exc:
            raise WrongKeyError() from exc
    if not legacy:
        raise ValueError("Enregistrement chiffré attendu.")
    return data
