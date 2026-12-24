"""Catégories et grille de gravité (conception §9). Le modèle propose impact et étendue ; la règle calcule la gravité,
et un analyste la confirme."""
CATEGORIES = {
    "phishing": "Hameçonnage", "account_compromise": "Compte compromis", "malware": "Logiciel malveillant",
    "ransomware": "Rançongiciel", "suspicious_login": "Connexion suspecte", "vulnerability_exposure": "Vulnérabilité",
    "data_leak": "Fuite de données", "denial_of_service": "Déni de service", "policy_violation": "Non-respect des règles",
    "other_unclear": "À préciser",
}
IMPACTS = {"none_observed": "Aucun effet constaté", "limited": "Effet limité", "significant": "Effet important"}
SCOPES = {"one_user": "Une personne ou un poste", "team": "Une équipe ou plusieurs postes", "organization": "Toute l’organisation ou un service critique"}
LEVELS = ("low", "medium", "high", "critical")
LEVEL_LABELS = {"low": "Faible", "medium": "Moyenne", "high": "Élevée", "critical": "Critique"}
MATRIX = {"none_observed": ("low", "medium", "medium"), "limited": ("medium", "high", "high"), "significant": ("high", "critical", "critical")}


def propose(category, impact, scope, *, kev_listed=False, internet_facing=False, exfiltration=False):
    level = MATRIX[impact][list(SCOPES).index(scope)]
    reasons = [f"{IMPACTS[impact]} · {SCOPES[scope]}"]
    if kev_listed and internet_facing and LEVELS.index(level) < LEVELS.index("high"):
        level = "high"
        reasons.append("Vulnérabilité exploitée (KEV) sur un système exposé à Internet : au moins élevée.")
    if category == "ransomware" and impact != "none_observed" or exfiltration:
        if level != "critical":
            level = "critical"
        reasons.append("Rançongiciel actif ou fuite confirmée : critique.")
    return {"level": level, "label": LEVEL_LABELS[level], "impact": impact, "scope": scope, "reasons": reasons, "confirmed": False}
