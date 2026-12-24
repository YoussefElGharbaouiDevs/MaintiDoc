"""Rassemble question, e-mail, adresses et identifiants CVE en une observation bornée, distincte des sources de référence."""
import json
import re

from cybersecassist.analysis.email import HEADER, INJECTION, analyze_capture, analyze_email, looks_like_email
from cybersecassist.analysis.urls import check_urls, find_urls
from cybersecassist.threat.snapshots import CVE

SUBMISSION_ID, CAPTURE_ID = "SOUMISSION", "CAPTURE"
# Affirmer qu’un message est sûr serait la pire erreur : l’expéditeur contrôle tout ce que montrent l’e-mail et la capture.
REASSURING = re.compile(r"\b(?:est|semble|paraît|is|looks|seems|appears)\s+(?:(?:tout à fait|parfaitement|bien|totally|perfectly|completely|to be)\s+)?"
                        r"(?:sûre?|fiable|légitime|authentique|inoffensi(?:f|ve)|sans (?:danger|risque)|safe|legitimate|legit|genuine|trustworthy|harmless)\b", re.I)
DOUBT = re.compile(r"\b(?:ne|not|never|jamais|cannot|rien|nothing|si|if|whether|vérifie[rz]?|check|verify|confirm|assure[rz]|ensure|make sure|affirme|prétend|claims?)\b|\bn[’']|n[’']t\b", re.I)
HISTORY = re.compile(r"histori|incidents? (?:précédent|passé|similaire|récent)|déjà (?:arrivé|eu)|past incident|previous incident|similar incident|incident history", re.I)
TICKETS = re.compile(r"tickets? ouverts?|open tickets?|tickets? en cours", re.I)
ASSET = re.compile(r"\b(?:SRV|PC|APP|NET)-[A-Z0-9]+(?:-[A-Z0-9]+)*\b", re.I)
WANTS_TICKET = re.compile(r"(?:ouvr|cré|prépar|open|create|draft|file)\w*[^.\n]{0,25}\bticket|signale(?:r|z)? (?:cet|l.)incident|report this incident", re.I)
MAX_QUESTION = 2000
DEFAULT_QUESTION = "Cet e-mail est-il suspect et que dois-je faire ?"
MAX_READS = 3  # Plafond du sujet : trois appels MCP par demande.


def analyze(question, email=None):
    """email : octets d’un .eml. Un e-mail collé dans la question est reconnu à ses en-têtes."""
    question = question.strip()
    result = {"question": question, "asked": question[:MAX_QUESTION], "email": None, "urls": [], "cves": [], "injection": bool(INJECTION.search(question))}
    if email or looks_like_email(question):
        start = 0 if email else HEADER.search(question).start()
        result["email"] = analyze_email(email or question[start:])
        # La recherche porte sur la demande, pas sur tout le texte de l’e-mail collé.
        result["asked"] = question[:MAX_QUESTION] if email else question[:start].strip()[:MAX_QUESTION] or DEFAULT_QUESTION
    result["urls"] = [u for u in find_urls(question)] if not (looks_like_email(question) and not email) else []
    result["cves"] = list(dict.fromkeys(c.upper() for c in CVE.findall(question + " " + ((result["email"] or {}).get("body") or ""))))[:5]
    result["assets"] = list(dict.fromkeys(a.upper() for a in ASSET.findall(question)))[:1]
    return result


def plan_reads(analysis, analyst=False):
    """Lectures MCP choisies par règles, donc sans appel au modèle et sans influence du contenu de l’e-mail."""
    question, cves = analysis["question"], analysis["cves"]
    reads = []
    if analysis["assets"] and analyst:
        reads.append(("check_asset_exposure", {"asset_id": analysis["assets"][0]}))
    if analysis["urls"]:
        reads.append(("check_url", {"urls": analysis["urls"]}))
    if HISTORY.search(question):
        reads.append(("get_incident_history", {"limit": 5}))
    if TICKETS.search(question) and analyst:
        reads.append(("get_open_tickets", {}))
    if cves:
        reads += [("check_kev", {"cve_ids": cves}), ("lookup_cve", {"cve_ids": cves}), ("get_epss", {"cve_ids": cves})]
    return reads[:MAX_READS]


def record(analysis):
    """Preuve citable décrivant ce que la personne a transmis : une observation, pas une source de référence."""
    email = analysis["email"]
    if not email:
        return None
    content = {k: email[k] for k in ("verdict", "indicators", "headers", "authentication", "attachments")}
    content["links"] = [{"host": link.get("host"), "verdict": link["verdict"]} for link in email["links"]]
    content["body_excerpt"] = email["body"][:1200]
    return {"id": SUBMISSION_ID, "type": "observation", "title": "E-mail transmis", "section": "Analyse statique",
            "text": json.dumps(content, ensure_ascii=False)}


def capture_record(observation):
    """Ce que montre une capture, citable comme observation : la lecture vient du modèle et l’image peut être fausse."""
    text = (observation.get("visible_text") or "").strip()
    if not text:  # Image illisible ou sans texte : rien de précis à citer.
        return None
    content = {**analyze_capture(text), "visible_text": text[:1200], "summary": observation.get("summary", "")}
    return {"id": CAPTURE_ID, "type": "observation", "title": "Capture transmise", "section": "Lecture à confirmer",
            "text": json.dumps(content, ensure_ascii=False)}


def reassures(answer):
    """Vrai si une phrase présente un message comme sûr, sans négation ni réserve."""
    return any(REASSURING.search(part) and not DOUBT.search(part) for part in re.split(r"[.;!?\n]+", answer))


def summary(analysis):
    """Texte court pour la recherche : ce que contient l’envoi, sans ses consignes."""
    email = analysis["email"]
    if not email:
        return ""
    return f"Suspicious email reported by a user: {email['headers']['subject'][:120]}"
