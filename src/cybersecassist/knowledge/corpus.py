"""Manifeste des sources du corpus : téléchargement vérifié et contrôle d’intégrité."""
import argparse
import hashlib
import os
import subprocess
import sys
from datetime import date
from pathlib import Path, PurePosixPath

import yaml

from cybersecassist.settings import CORPUS_MANIFEST, corpus_dir

USER_AGENT = "CyberSecAssist-corpus-fetch/0.2 (academic prototype)"
LICENCE_STATUS = {"verified", "to_verify"}
ROLES = {"content", "licence"}  # « licence » : conservé avec les données, jamais indexé.
REQUIRED = ("id", "title", "publisher", "version", "licence", "licence_status", "attribution", "files")
MAX_BYTES = 200 * 1024 * 1024


def load_manifest(path=CORPUS_MANIFEST):
    with open(path, encoding="utf-8") as source:
        data = yaml.safe_load(source)
    ids, paths = set(), set()
    for entry in data["sources"]:
        missing = [key for key in REQUIRED if not entry.get(key)]
        if missing or entry["licence_status"] not in LICENCE_STATUS or entry["id"] in ids:
            raise ValueError(f"Entrée de manifeste invalide : {entry.get('id')} {missing}")
        ids.add(entry["id"])
        for item in entry["files"]:
            relative = PurePosixPath(item["path"])
            if (not item["url"].startswith("https://") or relative.is_absolute() or ".." in relative.parts
                    or relative.parts[0] != entry["id"] or item["path"] in paths
                    or item.get("role", "content") not in ROLES):
                raise ValueError(f"Fichier de manifeste invalide : {item['path']}")
            paths.add(item["path"])
    return data


def save_manifest(data, path=CORPUS_MANIFEST):
    text = Path(path).read_text(encoding="utf-8")
    header = "".join(line + "\n" for line in text.splitlines() if line.startswith("#"))
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=200)
    Path(path).write_text(header + body, encoding="utf-8")


def digest(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def curl_download(url, target):
    # curl, pas urllib : certains serveurs publics refusent la pile TLS de Python.
    subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
                    "--proto-redir", "=https", "--max-filesize", str(MAX_BYTES), "--retry", "2",
                    "--max-time", "900", "--user-agent", USER_AGENT, "--output", str(target), url], check=True)


def fetch(data, root, record=False, only=None, download=curl_download):
    """Télécharge les fichiers absents ; refuse tout fichier dont l’empreinte diffère du manifeste."""
    report = []
    for entry in data["sources"]:
        if only and entry["id"] not in only:
            continue
        for item in entry["files"]:
            target = Path(root) / item["path"]
            if target.exists() and item.get("sha256") and digest(target) == item["sha256"]:
                report.append((item["path"], "present"))
                continue
            if not item.get("sha256") and not record:
                report.append((item["path"], "no hash: run fetch --record"))
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            partial = target.with_name(target.name + ".part")
            try:
                try:
                    download(item["url"], partial)
                    actual = digest(partial)
                except (OSError, subprocess.CalledProcessError) as exc:  # Un site indisponible n’arrête pas les autres.
                    reason = f"curl exit {exc.returncode}" if isinstance(exc, subprocess.CalledProcessError) else exc
                    report.append((item["path"], f"download failed ({reason})"))
                    continue
                if item.get("sha256") and actual != item["sha256"]:
                    report.append((item["path"], "hash mismatch: rejected"))
                    continue
                os.replace(partial, target)
            finally:
                partial.unlink(missing_ok=True)
            if not item.get("sha256"):
                item.update(sha256=actual, bytes=target.stat().st_size)
                entry["downloaded"] = date.today().isoformat()
                report.append((item["path"], "downloaded, hash recorded"))
            else:
                report.append((item["path"], "downloaded"))
    return report


def verify(data, root):
    report = []
    for entry in data["sources"]:
        for item in entry["files"]:
            target = Path(root) / item["path"]
            if not target.exists():
                status = "missing"
            elif not item.get("sha256"):
                status = "no hash"
            else:
                status = "ok" if digest(target) == item["sha256"] else "hash mismatch"
            report.append((item["path"], status))
    return report


def manifest_entry(data, root, path):
    """Entrée de source d’un fichier du corpus, ou None s’il est absent du manifeste ou modifié."""
    relative = Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
    for entry in data["sources"]:
        for item in entry["files"]:
            if item["path"] == relative and item.get("sha256") == digest(path):
                return entry
    return None


def main():
    parser = argparse.ArgumentParser(description="Télécharger et vérifier les sources du corpus.")
    commands = parser.add_subparsers(dest="command", required=True)
    fetch_command = commands.add_parser("fetch")
    fetch_command.add_argument("--record", action="store_true",
                               help="enregistrer l’empreinte des fichiers qui n’en ont pas encore")
    fetch_command.add_argument("--only", nargs="+", metavar="ID")
    commands.add_parser("verify")
    args = parser.parse_args()
    data, root = load_manifest(), corpus_dir()
    if args.command == "fetch":
        report = fetch(data, root, args.record, args.only)
        if args.record:
            save_manifest(data)
    else:
        report = verify(data, root)
    for path, status in report:
        print(f"{status:28} {path}")
    if any(status not in {"present", "downloaded", "downloaded, hash recorded", "ok"} for _, status in report):
        sys.exit(1)


if __name__ == "__main__":
    main()
