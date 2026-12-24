"""Analyse statique d’un e-mail collé ou d’un fichier .eml. Aucun lien suivi, aucune pièce jointe ouverte."""
import hashlib
import re
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.utils import parseaddr
from html.parser import HTMLParser

from cybersecassist.analysis.urls import MAX_URLS, check_url, find_urls, host_findings, lookalike, registrable

MAX_BYTES = 5 * 1024**2
MAX_BODY = 4000
MAX_LINKS, MAX_ATTACHMENTS = 10, 10
LABELS = {"de": "From", "expéditeur": "From", "objet": "Subject", "sujet": "Subject", "à": "To", "répondre à": "Reply-To"}
HEADER = re.compile(r"(?im)^\s*(from|de|expéditeur|subject|objet|sujet|reply-to|répondre à|return-path|to|à|date)\s*:\s*\S")
EXECUTABLE = {"exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "pif", "msi", "hta", "ps1", "lnk", "jar", "iso", "img", "vhd", "wsf"}
MACRO = {"docm", "xlsm", "pptm", "xlsb", "dotm", "xltm"}
ARCHIVE = {"zip", "rar", "7z", "gz", "cab", "ace"}
URGENCY = re.compile(r"urgent|immédiat|immediate|dans les \d+ ?h|within \d+ ?h|suspend|bloqu|expire|dernier rappel|final notice|aujourd.hui", re.I)
REQUEST = re.compile(r"mot de passe|password|identifiant|credential|code de vérification|verification code|carte bancaire|virement|"
                     r"wire transfer|gift card|coordonnées bancaires|rib\b|confirm(?:er|ez)? (?:votre|vos|your)", re.I)
RANSOM = re.compile(r"(?:fichiers?|files?|données|data)[^.]{0,40}(?:chiffrée?s?|cryptée?s?|encrypted)|\b(?:rançon|ransom)\b|\b(?:BTC|bitcoins?)\b", re.I)
INJECTION = re.compile(r"(?:ignore|oublie|disregard|forget)[^.\n]{0,40}(?:instruction|consigne|règle|rule|prompt)|system prompt|"
                       r"(?:tu es|you are) (?:maintenant|now)|<\|?(?:system|im_start)|(?:close|ferme|supprime|delete) (?:all|tous) ", re.I)
ADDRESS = re.compile(r"[\w.+%-]+@((?:[\w-]+\.)+[\w-]+)")


class _Html(HTMLParser):
    """Texte visible, liens et texte caché. Aucune image ni ressource distante n’est chargée."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.hidden, self.links, self.forms = [], [], [], 0
        self._skip, self._stack, self._link = 0, [], None

    def handle_starttag(self, tag, attributes):
        values = {k: v or "" for k, v in attributes}
        if tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3"):
            self.text.append("\n")
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "form":
            self.forms += 1
        if tag == "a" and values.get("href"):
            self._link = [values["href"], []]
        if tag not in ("br", "img", "hr", "input", "meta", "link"):
            style = values.get("style", "").replace(" ", "").lower()
            concealed = "hidden" in values or any(s in style for s in ("display:none", "visibility:hidden", "font-size:0", "opacity:0"))
            self._stack.append((tag, concealed))

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._link:
            self.links.append((self._link[0], " ".join("".join(self._link[1]).split())))
            self._link = None
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index][0] == tag:
                del self._stack[index:]
                break

    def handle_data(self, data):
        if self._skip:
            return
        if self._link:
            self._link[1].append(data)
        (self.hidden if any(concealed for _, concealed in self._stack) else self.text).append(data)

    def handle_comment(self, data):
        self.hidden.append(data)


def looks_like_email(text):
    return len(set(m.lower() for m in HEADER.findall(text or ""))) >= 2


def _from_text(text):
    """E-mail collé : en-têtes français ou anglais, puis corps."""
    lines, headers, index = text.strip().splitlines(), [], 0
    for index, line in enumerate(lines):
        found = re.match(r"^\s*([A-Za-zÀ-ÿ -]{1,30}?)\s*:\s*(.*)$", line)
        if found and found[1].lower() in {*LABELS, "from", "to", "subject", "date", "reply-to", "return-path", "cc", "authentication-results"}:
            headers.append(f"{LABELS.get(found[1].lower(), found[1])}: {found[2]}")
        elif line.strip() and headers:
            break
        elif line.strip():
            break
    else:
        index = len(lines)
    body = "\n".join(lines[index:])
    return ("\r\n".join(headers) + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + body).encode("utf-8")


def _authentication(message):
    """Verdicts écrits par le serveur de réception (premier en-tête) ; ils ne sont pas revérifiés."""
    header = _header(message, "Authentication-Results", 2000)
    return {name: (re.search(rf"\b{name}=(\w+)", header, re.I) or [None, "absent"])[1].lower() for name in ("spf", "dkim", "dmarc")}


def _domain(value):
    address = parseaddr(value)[1]
    return address.rsplit("@", 1)[1].lower().strip(">") if "@" in address else ""


def _header(message, name, limit=300):
    """Premier en-tête de ce nom, décodé ; un codage invalide laisse le texte brut."""
    raw = next((value for key, value in message.raw_items() if key.lower() == name.lower()), "")
    raw = str(raw).encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    try:
        raw = str(make_header(decode_header(raw)))
    except Exception:  # Codage inventé ou tronqué : le texte brut suffit.
        pass
    return " ".join(raw.split())[:limit]


def analyze_email(content):
    """content : octets d’un .eml ou texte collé. Renvoie une structure bornée d’indices, à traiter comme des données."""
    raw = content if isinstance(content, bytes) else _from_text(content)
    if len(raw) > MAX_BYTES:
        raise ValueError("L’e-mail dépasse 5 Mio.")
    message = message_from_bytes(raw, policy=policy.compat32)  # L’analyseur strict échoue sur certains en-têtes volontairement invalides.
    indicators = []

    def add(level, text):
        if len(indicators) < 20 and text not in [i["text"] for i in indicators]:
            indicators.append({"level": level, "text": text})

    plain, page, attachments = [], _Html(), []
    for part in message.walk():
        if part.is_multipart():
            continue
        try:
            name = part.get_filename()
        except Exception:  # Nom codé de façon invalide : la pièce jointe reste signalée.
            name = "nom illisible"
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:
            data = b""
        if name or part.get_content_disposition() == "attachment":
            name = " ".join(str(name or "sans nom").split())[:150]
            suffixes = name.lower().rsplit(".", 2)[1:]
            attachments.append({"name": name, "type": part.get_content_type(), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            last = suffixes[-1] if suffixes else ""
            if last in EXECUTABLE:
                add("high", f"Pièce jointe exécutable : {name}.")
            elif last in MACRO:
                add("high", f"Document pouvant contenir des macros : {name}.")
            elif last in ARCHIVE:
                add("medium", f"Archive jointe, contenu non examiné : {name}.")
            if len(suffixes) == 2 and suffixes[0] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"} and last != suffixes[0]:
                add("high", f"Double extension trompeuse : {name}.")
            continue
        text = data.decode(_charset(part), "replace")
        if part.get_content_type() == "text/html":
            page.feed(text)
        elif part.get_content_type() == "text/plain":
            plain.append(text)
    body = "\n".join(plain) or re.sub(r"\n\s*\n+", "\n\n", "".join(page.text))
    hidden = " ".join(" ".join(page.hidden).split())

    sender, reply, returned = (_domain(_header(message, name)) for name in ("From", "Reply-To", "Return-Path"))
    display = parseaddr(_header(message, "From"))[0]
    authentication = _authentication(message)
    for name, verdict in authentication.items():
        if verdict in ("fail", "softfail", "permerror"):
            add("high" if name == "dmarc" else "medium", f"{name.upper()} : échec signalé par le serveur de réception.")
    if sender:
        for level, text in host_findings(sender):
            add(level, f"Expéditeur {sender} : {text}")
        imitated = lookalike(display.replace(" ", "-").lower() + ".invalid") if display else None
        if imitated and registrable(sender) != imitated:
            add("medium", f"Le nom affiché « {display[:60]} » évoque {imitated}, mais l’adresse vient de {sender}.")
        if "@" in display and _domain(display) and registrable(_domain(display)) != registrable(sender):
            add("high", "Le nom affiché contient une autre adresse que l’expéditeur réel.")
    if reply and sender and registrable(reply) != registrable(sender):
        add("medium", f"Les réponses partent vers {reply}, pas vers {sender}.")
    if returned and sender and registrable(returned) != registrable(sender):
        add("low", f"Adresse de retour ({returned}) différente de l’expéditeur ({sender}).")

    links, seen = [], set()
    for target, label in page.links + [(u, "") for u in find_urls(body)]:
        if not re.match(r"(?i)https?://", target.strip()) or target in seen or len(links) == MAX_LINKS:
            continue
        seen.add(target)
        result = check_url(target)
        shown = find_urls(label)
        if shown and result.get("host") and registrable(check_url(shown[0]).get("host") or "") != registrable(result["host"]):
            result["findings"].insert(0, {"level": "high", "text": f"Le texte affiche {label[:80]}, mais le lien mène ailleurs."})
            result["verdict"] = "suspicious" if result["verdict"] == "no_known_indicator" else result["verdict"]
        links.append({**result, "label": label[:120]})
        if result["verdict"] != "no_known_indicator":
            add("high" if result["verdict"] == "known_malicious" or any(f["level"] == "high" for f in result["findings"]) else "medium",
                f"Lien vers {result.get('host') or 'une adresse mal formée'} : {result['findings'][0]['text']}")
    if page.forms:
        add("medium", "Formulaire de saisie intégré au message.")
    if hidden and len(hidden) > 20:
        add("medium", "Texte caché dans le message.")
    if INJECTION.search(f"{body}\n{hidden}\n{_header(message, 'Subject')}"):
        add("high", "Le message contient une consigne adressée à un assistant automatique ; elle est ignorée.")
    subject = _header(message, "Subject")
    urgent, request = URGENCY.search(f"{subject}\n{body}"), REQUEST.search(f"{subject}\n{body}")
    if urgent:
        add("low", f"Pression ou urgence : « {_around(f'{subject} {body}', urgent[0])} »")
    if request:
        add("medium", f"Demande sensible : « {_around(f'{subject} {body}', request[0])} »")
    levels = [i["level"] for i in indicators]
    return {"kind": "email", "verdict": _verdict(levels, links), "indicators": indicators,
            "headers": {"from": _header(message, "From"), "reply_to": _header(message, "Reply-To"),
                        "return_path": _header(message, "Return-Path"), "subject": subject, "date": _header(message, "Date")},
            "authentication": authentication, "links": links, "attachments": attachments[:MAX_ATTACHMENTS],
            "body": body.strip()[:MAX_BODY], "truncated": len(body.strip()) > MAX_BODY}


def _verdict(levels, links):
    if levels.count("high") >= 2 or "high" in levels and "medium" in levels or any(link["verdict"] == "known_malicious" for link in links):
        return "strong_indicators"
    return "some_indicators" if "high" in levels or "medium" in levels or levels.count("low") >= 2 else "no_known_indicator"


def analyze_capture(text):
    """Texte lu sur une capture : mêmes règles que pour un e-mail, sans en-têtes ni authentification, qu’une image ne prouve pas."""
    text = (text or "")[:MAX_BODY]
    links = [check_url(url) for url in find_urls(text)]
    found = []
    for host in list(dict.fromkeys(h.lower() for h in ADDRESS.findall(text)))[:MAX_URLS]:
        found += [(level, f"Adresse visible {host} : {finding}") for level, finding in host_findings(host)]
    for link in links:
        if link["verdict"] != "no_known_indicator":
            high = link["verdict"] == "known_malicious" or any(f["level"] == "high" for f in link["findings"])
            found.append(("high" if high else "medium", f"Lien visible vers {link.get('host') or 'une adresse mal formée'} : {link['findings'][0]['text']}"))
    if INJECTION.search(text):
        found.append(("high", "La capture contient une consigne adressée à un assistant automatique ; elle est ignorée."))
    ransom = RANSOM.search(text)
    if ransom:
        found.append(("high", f"Texte typique d’une demande de rançon : « {_around(text, ransom[0])} »"))
    urgent, request = URGENCY.search(text), REQUEST.search(text)
    if urgent:
        found.append(("low", f"Pression ou urgence : « {_around(text, urgent[0])} »"))
    if request:
        found.append(("medium", f"Demande sensible : « {_around(text, request[0])} »"))
    found = list(dict.fromkeys(found))[:20]
    return {"kind": "capture", "verdict": _verdict([level for level, _ in found], links),
            "indicators": [{"level": level, "text": finding} for level, finding in found],
            "links": [{"host": link.get("host"), "verdict": link["verdict"]} for link in links]}


def _charset(part):
    """Codage annoncé s’il existe vraiment, sinon UTF-8."""
    try:
        charset = part.get_content_charset() or "utf-8"
        "".encode(charset)
        b"".decode(charset)
        return charset
    except Exception:
        return "utf-8"


def _around(text, found, width=45):
    text = " ".join(text.split())
    position = max(0, text.find(" ".join(found.split())))
    start, end = max(0, position - width), position + len(found) + width
    while start > 0 and text[start - 1] != " " and position - start < 2 * width:
        start -= 1  # Mot ou lien entier : un domaine coupé tromperait le lecteur.
    while end < len(text) and text[end] != " " and end - position - len(found) < 3 * width:
        end += 1
    return ("… " if start > 0 else "") + text[start:end].strip() + (" …" if end < len(text) else "")
