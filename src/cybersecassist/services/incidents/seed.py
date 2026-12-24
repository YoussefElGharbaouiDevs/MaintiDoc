"""Organisation fictive : inventaire et historique de démonstration, reproductibles et étiquetés « synthetic »."""
import argparse
import json
import random
from datetime import datetime, timedelta, timezone

from cybersecassist.services.incidents.store import _seal, database
from cybersecassist.settings import data_dir

# (fournisseur KEV, produit KEV, nom de produit CPE, version installée) : noms réels, équipements inventés.
SOFTWARE = {
    "fortios": ("Fortinet", "FortiOS", "fortios", "7.2.4"), "panos": ("Palo Alto Networks", "PAN-OS", "pan-os", "10.2.6"),
    "exchange": ("Microsoft", "Exchange Server", "exchange_server", "2019"), "confluence": ("Atlassian", "Confluence", "confluence_data_center", "8.4.0"),
    "vcenter": ("VMware", "vCenter Server", "vcenter_server", "7.0"), "moveit": ("Progress", "MOVEit Transfer", "moveit_transfer", "2023.0.1"),
    "citrix": ("Citrix", "NetScaler ADC", "netscaler_application_delivery_controller", "13.1-45.61"), "chrome": ("Google", "Chromium", "chrome", "118.0.5993"),
    "winrar": ("RARLAB", "WinRAR", "winrar", "6.21"), "windows": ("Microsoft", "Windows", "windows_11_22h2", "10.0.22621"),
    "screenconnect": ("ConnectWise", "ScreenConnect", "screenconnect", "23.9.7"), "struts": ("Apache", "Struts", "struts", "2.5.30"),
}
ASSETS = [("SRV-MAIL-01", "Serveur de messagerie", "it-ops", 1, ["exchange"]), ("NET-FW-01", "Pare-feu siège", "it-ops", 1, ["fortios"]),
          ("NET-FW-02", "Pare-feu agence", "it-ops", 1, ["panos"]), ("NET-VPN-01", "Passerelle d’accès distant", "it-ops", 1, ["citrix"]),
          ("SRV-WIKI-01", "Wiki interne", "it-ops", 0, ["confluence"]), ("SRV-VIRT-01", "Gestion de la virtualisation", "it-ops", 0, ["vcenter"]),
          ("SRV-SFTP-01", "Échange de fichiers", "finance", 1, ["moveit"]), ("SRV-SUPPORT-01", "Assistance à distance", "it-ops", 1, ["screenconnect"]),
          ("APP-RH-01", "Portail RH", "rh", 1, ["struts"]), ("APP-PAIE-01", "Application de paie", "finance", 0, ["struts"])]
ASSETS += [(f"PC-{team.upper()}-{n:02d}", f"Ordinateur portable {team} {n}", team, 0, ["windows", "chrome"] + (["winrar"] if n % 2 else []))
           for team in ("finance", "rh", "it-ops", "ventes") for n in range(1, 6)]
STORIES = {
    "phishing": ("Faux e-mail {brand} signalé", "Un message imitant {brand} demandait une connexion urgente.", "Message retiré des boîtes, domaine bloqué."),
    "account_compromise": ("Compte utilisé depuis un pays inhabituel", "Des connexions inconnues ont suivi une saisie du mot de passe sur un faux site.", "Sessions révoquées, mot de passe réinitialisé, MFA activée."),
    "malware": ("Alerte antivirus sur un poste {team}", "Un document joint a lancé un script détecté par l’antivirus.", "Poste isolé puis réinstallé."),
    "ransomware": ("Fichiers chiffrés sur un partage {team}", "Des fichiers ont changé d’extension et une note de rançon est apparue.", "Partage isolé, restauration depuis la sauvegarde hors ligne."),
    "suspicious_login": ("Échecs de connexion répétés", "Plus de cent échecs en dix minutes sur un compte {team}.", "Adresse source bloquée, aucun accès obtenu."),
    "vulnerability_exposure": ("Correctif manquant sur un serveur exposé", "Le contrôle hebdomadaire a relevé une version vulnérable.", "Correctif appliqué et version vérifiée."),
    "data_leak": ("Fichier client partagé par erreur", "Un tableur {team} était accessible par lien public.", "Lien supprimé, journal d’accès examiné."),
    "denial_of_service": ("Portail indisponible", "Un volume anormal de requêtes a saturé le portail.", "Filtrage activé chez l’hébergeur."),
    "policy_violation": ("Clé USB personnelle connectée", "Une clé non autorisée a été branchée sur un poste {team}.", "Clé retirée, rappel des règles."),
}
RESULTS = {"phishing": "low", "account_compromise": "high", "malware": "medium", "ransomware": "critical", "suspicious_login": "medium",
           "vulnerability_exposure": "high", "data_leak": "high", "denial_of_service": "high", "policy_violation": "low"}


def seed(path, count=60, reference=None):
    """N’ajoute rien si des données fictives existent déjà."""
    reference = reference or datetime.now(timezone.utc)
    rng = random.Random(15)
    with database(path) as db:
        for identifier, name, team, internet, software in ASSETS:
            items = [dict(zip(("vendor", "product", "cpe", "version"), SOFTWARE[s])) for s in software]
            db.execute("INSERT OR IGNORE INTO assets VALUES(?,?,?,?,?)", (identifier, name, team, internet, json.dumps(items)))
        if db.execute("SELECT 1 FROM incidents WHERE source='synthetic' LIMIT 1").fetchone():
            return 0
        names = list(STORIES)
        for index in range(count):
            category, team = names[index % len(names)], rng.choice(["finance", "rh", "it-ops", "ventes"])
            title, story, action = (t.format(brand=rng.choice(["Microsoft", "DHL", "PayPal"]), team=team) for t in STORIES[category])
            closed = index < count - 6
            body = {"title": title, "description": f"{story} (Donnée fictive de démonstration.)", "evidence": ["Donnée fictive"],
                    "actions_taken": action, "resolution": "Clos après vérification." if closed else ""}
            created = reference - timedelta(days=(count - index) * 5, hours=rng.randrange(24))
            db.execute("""INSERT INTO incidents(created,team,reporter,category,severity,status,body,source)
                          VALUES(?,?,'synthetic',?,?,?,?,'synthetic')""",
                       (created.isoformat(timespec="seconds"), team, category, RESULTS[category], "closed" if closed else "open", _seal(path, body)))
    return count


if __name__ == "__main__":
    argparse.ArgumentParser(description="Créer l’inventaire et l’historique fictifs.").parse_args()
    print(f"{seed(data_dir() / 'security.sqlite')} incidents fictifs ajoutés, {len(ASSETS)} équipements.")
