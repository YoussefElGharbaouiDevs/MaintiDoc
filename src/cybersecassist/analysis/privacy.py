"""Masquage des données personnelles et des secrets avant un ticket ou un envoi à l’API du modèle."""
import re

# « Mon mot de passe est volé » décrit la situation : ce mot n’est pas le mot de passe.
STATES = ("compromis|volé|perdu|expiré|oublié|faible|bloqué|incorrect|connu|le même|the same|stolen|compromised|lost|expired|"
          "forgotten|weak|locked|wrong|leaked|not|no longer|required")
RULES = [
    (re.compile(r"(?i)\b(mot de passe|password|passwd|mdp|pwd|code pin|pin)(\s*[:=]\s*|\s+(?:est|is)\s+(?!(?:" + STATES + r")\b))(\S+)"), r"\1\2[masqué]"),
    (re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"), "[IBAN masqué]"),
    (re.compile(r"(?<![\w+])(?<!\d\.)(?!\d{1,3}(?:\.\d{1,3}){3}(?![\d.]))\+?\d(?:[ .\-]?\d){8,13}(?![\w])"), "[numéro masqué]"),
]
CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


def _luhn(digits):
    total = sum(sum(divmod(int(d) * (2 if i % 2 else 1), 10)) for i, d in enumerate(reversed(digits)))
    return total % 10 == 0


def mask(text):
    text = CARD.sub(lambda m: "[carte masquée]" if _luhn(re.sub(r"\D", "", m[0])) else m[0], text or "")
    for pattern, replacement in RULES:
        text = pattern.sub(replacement, text)
    return text


# Le domaine reste lisible : c’est souvent l’indice qui révèle un hameçonnage.
ADDRESS = re.compile(r"[\w.+%-]+@((?:[\w-]+\.)+[\w-]+)")
URL_LOGIN = re.compile(r"(https?://)[^\s/@\"'<>\\]+@", re.I)
URL_PARAMETERS = re.compile(r"(https?://[^\s?#\"'<>\\]+)[?#][^\s\"'<>\\]+", re.I)


def _mask_links(text):
    text = URL_PARAMETERS.sub(r"\1?[paramètres masqués]", text or "")
    return ADDRESS.sub(r"[adresse]@\1", URL_LOGIN.sub(r"\1[identifiants]@", text))


def mask_outgoing(text):
    """Texte écrit ou transmis par une personne, avant l’envoi à l’API : secrets, numéros, adresses et paramètres de liens."""
    return mask(_mask_links(text))


def mask_tool_result(text):
    """Résultat d’un outil : les numéros y sont des dates et des scores, à garder. Les tickets sont déjà masqués à leur création."""
    return _mask_links(text)
