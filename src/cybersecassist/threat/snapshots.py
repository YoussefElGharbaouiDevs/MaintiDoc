"""Instantanés datés de données de menace : KEV, NVD, EPSS et OpenPhish.

Le téléchargement est une tâche séparée (`python -m cybersecassist.threat.snapshots sync`). Pendant une réponse,
seule la copie locale est lue : aucune donnée d’un utilisateur ne sort de la machine.
"""
import argparse
import csv
import gzip
import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from cybersecassist.knowledge.corpus import curl_download
from cybersecassist.settings import data_dir

CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
STALE_DAYS = 7
KEPT_FILES = 3
FIRST_NVD_YEAR = 2023
NVD_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{part}.json.gz"
FEEDS = {
    "kev": {"title": "CISA Known Exploited Vulnerabilities", "suffix": "json",
            "url": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"},
    "nvd": {"title": "NIST National Vulnerability Database", "suffix": "json.gz", "url": NVD_URL},
    "epss": {"title": "FIRST EPSS", "suffix": "csv.gz", "url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"},
    "openphish": {"title": "OpenPhish community feed", "suffix": "txt",
                  "url": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"},
}


def threat_dir():
    return data_dir() / "ti"


@contextmanager
def database():
    threat_dir().mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(threat_dir() / "threat.sqlite", timeout=30)) as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS feeds (name TEXT PRIMARY KEY, snapshot TEXT NOT NULL, fetched TEXT NOT NULL,
                url TEXT NOT NULL, sha256 TEXT NOT NULL, rows INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS nvd (cve TEXT PRIMARY KEY, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS phishing (url TEXT PRIMARY KEY, host TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS phishing_host ON phishing(host);
        """)
        with db:
            yield db


def normalize_url(url):
    """Forme comparable : hôte en minuscules, sans fragment ni « / » final."""
    parts = urlsplit(url.strip())
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), parts.query, ""))


# ---------------------------------------------------------------- lecture des fichiers

def parse_kev(content):
    data = json.loads(content)
    rows = []
    for item in data["vulnerabilities"]:
        record = {"vendor": item.get("vendorProject"), "product": item.get("product"), "name": item.get("vulnerabilityName"),
                  "date_added": item.get("dateAdded"), "due_date": item.get("dueDate"),
                  "required_action": item.get("requiredAction"), "ransomware_use": item.get("knownRansomwareCampaignUse")}
        rows.append((item["cveID"].upper(), json.dumps(record, ensure_ascii=False)))
    return data["dateReleased"][:10], rows


def _cvss(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = entry["cvssData"]
            return {"version": data.get("version"), "score": data.get("baseScore"), "vector": data.get("vectorString"),
                    "severity": data.get("baseSeverity") or entry.get("baseSeverity"), "source": entry.get("source")}
    return None


MAX_MATCHES, MAX_VERSIONS = 60, 40  # Critères gardés par fiche ; versions transmises au modèle.


def parse_nvd(content):
    data = json.loads(gzip.decompress(content))
    rows = []
    for item in data["vulnerabilities"]:
        cve = item["cve"]
        matches = [m for c in cve.get("configurations", []) for node in c.get("nodes", []) for m in node.get("cpeMatch", [])
                   if m.get("vulnerable")]
        affected = [{k: m[k] for k in ("criteria", "versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                                       "versionEndExcluding") if m.get(k)} for m in matches[:MAX_MATCHES]]
        record = {"description": next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")[:1500],
                  "status": cve.get("vulnStatus"), "published": cve.get("published", "")[:10],
                  "modified": cve.get("lastModified", "")[:10], "cvss": _cvss(cve.get("metrics", {})), "affected": affected,
                  "references": [r["url"] for r in cve.get("references", [])[:5]]}
        rows.append((cve["id"].upper(), json.dumps(record, ensure_ascii=False)))
    return data["timestamp"][:10], rows


def parse_epss(content):
    text = gzip.decompress(content).decode("utf-8")
    first, body = text.split("\n", 1)
    found = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", first)
    if not found:
        raise ValueError("Date EPSS absente.")
    return found[1], [(r["cve"].upper(), float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(io.StringIO(body))]


def parse_openphish(content):
    urls = {normalize_url(line) for line in content.decode("utf-8", "replace").splitlines() if line.strip().startswith("http")}
    # Le fil n’est pas daté : la date de téléchargement fait foi.
    return datetime.now(timezone.utc).date().isoformat(), [(u, urlsplit(u).hostname or "") for u in sorted(urls)]


PARSERS = {"kev": parse_kev, "nvd": parse_nvd, "epss": parse_epss, "openphish": parse_openphish}
INSERTS = {"kev": "INSERT OR REPLACE INTO kev VALUES(?,?)", "nvd": "INSERT OR REPLACE INTO nvd VALUES(?,?)",
           "epss": "INSERT OR REPLACE INTO epss VALUES(?,?,?)", "openphish": "INSERT OR REPLACE INTO phishing VALUES(?,?)"}
TABLES = {"kev": "kev", "nvd": "nvd", "epss": "epss", "openphish": "phishing"}


def load(feed, contents, url):
    """Remplace un flux en une transaction : un fichier illisible laisse l’instantané précédent intact."""
    parsed = [PARSERS[feed](content) for content in contents]
    rows = sum(len(r) for _, r in parsed)
    if not rows:
        raise ValueError("Flux vide.")
    digest = hashlib.sha256(b"".join(contents)).hexdigest()
    with database() as db:
        db.execute(f"DELETE FROM {TABLES[feed]}")
        for _, values in parsed:
            db.executemany(INSERTS[feed], values)
        total = db.execute(f"SELECT count(*) FROM {TABLES[feed]}").fetchone()[0]
        db.execute("INSERT OR REPLACE INTO feeds VALUES(?,?,?,?,?,?)",
                   (feed, max(d for d, _ in parsed), datetime.now(timezone.utc).isoformat(timespec="seconds"), url, digest, total))
    return total


def sync(only=None, first_year=FIRST_NVD_YEAR, download=curl_download):
    """Télécharge puis charge chaque flux ; l’échec de l’un n’arrête pas les autres."""
    report = {}
    today = datetime.now(timezone.utc)
    for feed, details in FEEDS.items():
        if only and feed not in only:
            continue
        # Les années d’abord, puis « modified » : la version la plus récente d’une fiche l’emporte.
        parts = [*range(first_year, today.year + 1), "modified"] if feed == "nvd" else [None]
        folder = threat_dir() / feed / today.strftime("%Y%m%dT%H%M%S")
        folder.mkdir(parents=True, exist_ok=True)
        try:
            contents = []
            for part in parts:
                target = folder / f"{part or feed}.{details['suffix']}"
                download(details["url"].format(part=part) if part else details["url"], target)
                contents.append(target.read_bytes())
            report[feed] = f"ok ({load(feed, contents, details['url'])} entrées)"
        except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
            report[feed] = f"échec : {type(exc).__name__} {str(exc)[:160]}"
            for leftover in folder.iterdir():
                leftover.unlink()
            folder.rmdir()
            continue
        for old in sorted(p for p in folder.parent.iterdir() if p.is_dir())[:-KEPT_FILES]:
            for item in old.iterdir():
                item.unlink()
            old.rmdir()
    return report


# ---------------------------------------------------------------- consultation

def feed_state(db, feed):
    row = db.execute("SELECT * FROM feeds WHERE name=?", (feed,)).fetchone()
    if not row:
        return {"available": False, "note": f"Aucun instantané {FEEDS[feed]['title']} : lancer la synchronisation."}
    age = (datetime.now(timezone.utc).date() - datetime.fromisoformat(row["fetched"]).date()).days
    return {"available": True, "source": FEEDS[feed]["title"], "snapshot_date": row["snapshot"],
            **({"warning": f"Instantané vieux de {age} jours."} if age > STALE_DAYS else {})}


def status():
    with database() as db:
        return {feed: {**feed_state(db, feed), "rows": (db.execute("SELECT rows FROM feeds WHERE name=?", (feed,)).fetchone() or [0])[0]}
                for feed in FEEDS}


def clean_cves(values, limit=5):
    found = list(dict.fromkeys(m.upper() for value in values for m in CVE.findall(str(value))))
    if not found:
        raise ValueError("Identifiant CVE attendu, par exemple CVE-2024-3094.")
    return found[:limit]


def _records(feed, cves, build):
    with database() as db:
        state = feed_state(db, feed)
        return {**state, "results": [build(db, cve) for cve in clean_cves(cves)] if state["available"] else []}


def affected_versions(entries):
    """Versions touchées, regroupées par produit. Une liste coupée est annoncée : une version absente ne serait pas pour autant sûre."""
    products = {}
    for entry in entries:
        cpe = re.split(r"(?<!\\):", entry["criteria"])
        limits = [f"{sign} {entry[key]}" for key, sign in (("versionStartIncluding", "≥"), ("versionStartExcluding", ">"),
                                                          ("versionEndIncluding", "≤"), ("versionEndExcluding", "<")) if key in entry]
        version = ", ".join(limits) or {"*": "toutes", "-": "non précisée"}.get(cpe[5], cpe[5])
        versions = products.setdefault(f"{cpe[3]} {cpe[4]}".replace("\\", "").replace("_", " "), [])
        if version not in versions:
            versions.append(version)
    kept, room = {}, MAX_VERSIONS
    for product, versions in products.items():
        if room > 0:
            kept[product] = versions[:room]
            room -= len(kept[product])
    complete = len(entries) < MAX_MATCHES and sum(map(len, products.values())) <= MAX_VERSIONS
    note = ("Un correctif installé peut déjà protéger une version listée." if complete
            else "Liste incomplète : une version absente peut être touchée. Vérifier l’avis de l’éditeur.")
    return {"affected_versions": kept, "affected_note": note} if entries else {}


def lookup_cve(cves):
    def build(db, cve):
        row = db.execute("SELECT record FROM nvd WHERE cve=?", (cve,)).fetchone()
        if not row:
            return {"cve": cve, "found": False, "note": "Absente de la copie locale NVD ; cela ne prouve pas qu’elle n’existe pas."}
        record = json.loads(row["record"])
        affected = record.pop("affected")
        record.update(affected_versions(affected))
        return {"cve": cve, "found": True, **record}
    return _records("nvd", cves, build)


def check_kev(cves):
    def build(db, cve):
        row = db.execute("SELECT record FROM kev WHERE cve=?", (cve,)).fetchone()
        return {"cve": cve, "listed": bool(row), **(json.loads(row["record"]) if row else {})}
    return _records("kev", cves, build)


def get_epss(cves):
    def build(db, cve):
        row = db.execute("SELECT score,percentile FROM epss WHERE cve=?", (cve,)).fetchone()
        return {"cve": cve, "found": bool(row), **({"probability_30_days": row["score"], "percentile": row["percentile"]} if row else {})}
    return _records("epss", cves, build)


def known_phishing(url):
    """« url » si l’adresse exacte est dans le fil, « host » si seul le domaine y figure, sinon None."""
    normalized = normalize_url(url)
    with database() as db:
        state = feed_state(db, "openphish")
        if db.execute("SELECT 1 FROM phishing WHERE url=?", (normalized,)).fetchone():
            return "url", state
        host = urlsplit(normalized).hostname or ""
        return ("host" if host and db.execute("SELECT 1 FROM phishing WHERE host=? LIMIT 1", (host,)).fetchone() else None), state


def main():
    parser = argparse.ArgumentParser(description="Instantanés de données de menace.")
    commands = parser.add_subparsers(dest="command", required=True)
    update = commands.add_parser("sync", help="télécharger les flux")
    update.add_argument("--only", nargs="+", choices=list(FEEDS))
    update.add_argument("--first-year", type=int, default=int(os.getenv("CYBERSEC_NVD_FIRST_YEAR") or FIRST_NVD_YEAR))
    commands.add_parser("status")
    args = parser.parse_args()
    if args.command == "status":
        for feed, state in status().items():
            print(f"{feed:10} {state.get('snapshot_date', 'absent'):12} {state['rows']} entrées {state.get('warning', '')}")
        return
    report = sync(args.only, args.first_year)
    for feed, result in report.items():
        print(f"{feed:10} {result}")
    if any(r.startswith("échec") for r in report.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
