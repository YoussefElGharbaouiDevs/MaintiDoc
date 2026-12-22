"""Masquage des données personnelles et des secrets avant enregistrement dans un ticket."""
import re

RULES = [
    (re.compile(r"(?i)\b(mot de passe|password|passwd|mdp|pwd|code pin|pin)(\s*(?:est|is|:|=)\s*)(\S+)"), r"\1\2[masqué]"),
    (re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"), "[IBAN masqué]"),
    (re.compile(r"(?<![\w+])\+?\d(?:[ .\-]?\d){8,13}(?![\w])"), "[numéro masqué]"),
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
