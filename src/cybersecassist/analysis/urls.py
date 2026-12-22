"""Contrôles statiques d’adresses. Rien n’est ouvert ni résolu, et aucune adresse n’est envoyée à un tiers."""
import ipaddress
import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote, urlsplit

import yaml

from cybersecassist.settings import CONFIG_DIR
from cybersecassist.threat.snapshots import known_phishing

URL = re.compile(r"\b(?:https?://|hxxps?://|www\.)[^\s<>\"'»）)\]]+", re.IGNORECASE)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "t.ly"}
RISKY_SUFFIXES = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "icu", "cam", "rest", "sbs", "cfd"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "gouv", "ac", "edu"}
LURES = re.compile(r"login|signin|verify|verif|secure|account|compte|update|password|passe|billing|wallet|connexion|suspend", re.I)
MAX_URLS = 10


@lru_cache
def protected_domains():
    with open(CONFIG_DIR / "protected_domains.yaml", encoding="utf-8") as source:
        return frozenset(d.lower() for d in yaml.safe_load(source)["domains"])


def refang(url):
    url = re.sub(r"^hxxp", "http", url.strip().rstrip(".,;:!?"), flags=re.I).replace("[.]", ".").replace("(.)", ".")
    return url if "://" in url else f"http://{url}"


def find_urls(text):
    return list(dict.fromkeys(refang(u) for u in URL.findall(text or "")))[:MAX_URLS]


def registrable(host):
    """Domaine principal, par approximation : deux derniers éléments, trois pour « co.uk » ou « gov.ma »."""
    labels = host.lower().rstrip(".").split(".")
    size = 3 if len(labels) > 2 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2 else 2
    return ".".join(labels[-size:])


def distance(a, b, limit=2):
    """Distance d’édition, transposition comprise ; s’arrête au-delà de limit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    before, previous = None, list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        row = [i]
        for j, y in enumerate(b, 1):
            value = min(previous[j] + 1, row[-1] + 1, previous[j - 1] + (x != y))
            if before and j > 1 and i > 1 and x == b[j - 2] and a[i - 2] == y:
                value = min(value, before[j - 2] + 1)
            row.append(value)
        before, previous = previous, row
    return previous[-1]


def _skeleton(label):
    return label.translate(str.maketrans("01358", "oiesb")).replace("rn", "m").replace("vv", "w")


def lookalike(host):
    """Domaine protégé que l’hôte semble imiter, ou None."""
    domain = registrable(host)
    if domain in protected_domains():
        return None
    try:
        shown = host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        shown = host
    plain = "".join(c for c in unicodedata.normalize("NFKD", shown) if not unicodedata.combining(c)).translate(
        str.maketrans("аеорсухіӏ", "aeopcyxil")).lower()
    label = registrable(plain).split(".")[0]
    for known in sorted(protected_domains()):
        name = known.split(".")[0]
        if len(name) < 4:
            if re.search(rf"(^|[-.]){name}([-.]|$)", plain):
                return known
            continue
        close = 1 if len(name) < 8 else 2
        parts = [label, *label.split("-")]  # paypa1-secure.top
        if any(part != name and _skeleton(part) == _skeleton(name) for part in parts) or 0 < distance(label, name, close) <= close:
            return known
        if re.search(rf"(^|[-.]){re.escape(name)}([-.]|$)", plain):  # paypal-secure.com, paypal.com.exemple.net
            return known
    return None


def host_findings(host):
    findings = []
    try:
        ipaddress.ip_address(host)
        return [("high", "Adresse IP au lieu d’un nom de domaine.")]
    except ValueError:
        pass
    if "xn--" in host or not host.isascii():
        findings.append(("high", "Nom de domaine contenant des caractères internationaux, qui peuvent imiter des lettres latines."))
    imitated = lookalike(host)
    if imitated:
        findings.append(("high", f"Ressemble à {imitated} sans en être le domaine."))
    if registrable(host) in SHORTENERS:
        findings.append(("medium", "Raccourcisseur : la destination réelle est masquée."))
    if host.rsplit(".", 1)[-1] in RISKY_SUFFIXES:
        findings.append(("low", f"Extension .{host.rsplit('.', 1)[-1]} souvent utilisée par des sites malveillants."))
    if host.count(".") >= 4:
        findings.append(("low", "Nombre inhabituel de sous-domaines."))
    return findings


def check_url(url):
    """Verdict : known_malicious, suspicious ou no_known_indicator. Jamais « sûr »."""
    url = refang(url)
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        host, port = "", None
    if not host:
        return {"url": url[:300], "verdict": "suspicious", "findings": [{"level": "medium", "text": "Adresse mal formée."}]}
    findings = host_findings(host)
    if parts.username:
        findings.append(("high", "Texte placé avant « @ » pour masquer le vrai domaine."))
    if parts.scheme.lower() == "http":
        findings.append(("low", "Connexion non chiffrée (http)."))
    if port and port not in (80, 443):
        findings.append(("low", f"Port inhabituel : {port}."))
    if LURES.search(unquote(parts.path + "?" + parts.query)):
        findings.append(("low", "L’adresse évoque une connexion ou une vérification de compte."))
    listed, state = known_phishing(url)
    if listed == "url":
        findings.insert(0, ("high", f"Adresse présente dans OpenPhish (copie du {state['snapshot_date']})."))
    elif listed == "host":
        findings.insert(0, ("medium", f"Le domaine héberge une autre adresse signalée par OpenPhish (copie du {state['snapshot_date']})."))
    levels = [level for level, _ in findings]
    suspicious = "high" in levels or "medium" in levels or levels.count("low") >= 2
    return {"url": url[:300], "host": host, "findings": [{"level": level, "text": text} for level, text in findings],
            "verdict": "known_malicious" if listed == "url" else "suspicious" if suspicious else "no_known_indicator",
            "feed": state.get("snapshot_date") or state.get("note")}


def check_urls(urls):
    return {"results": [check_url(u) for u in list(dict.fromkeys(urls))[:MAX_URLS]],
            "note": "L’absence d’indice ne prouve pas qu’une adresse est sûre. Aucune adresse n’a été ouverte."}
