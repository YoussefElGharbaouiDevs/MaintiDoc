"""Suivi des expériences dans MLflow, si MLFLOW_TRACKING_URI est défini. Le fichier JSON reste la référence.

  python -m cybersecassist.evaluation.tracking                    importe les rapports déjà présents dans data/
  python -m cybersecassist.evaluation.tracking rapport.json ...   importe seulement ces rapports

Un rapport déjà importé est ignoré. Les questions des utilisateurs ne sont jamais envoyées : seuls les rapports de
scénarios fictifs et d’entraînement passent par ce module.
"""
import argparse
import hashlib
import json
import logging
import os
import re
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from cybersecassist.settings import PROJECT_ROOT, data_dir

EXPERIMENTS = {"scenario-evaluation": "cybersecassist-assistant",
               "reranker-evaluation": "cybersecassist-reranker", "reranker-training": "cybersecassist-reranker"}
STAMP = re.compile(r"(\d{8}T\d{6}Z)")
log = logging.getLogger("cybersecassist")


def code_version():
    """Commit du code, suivi de « +modifié » si des fichiers suivis ont changé. Vide hors d’un dépôt Git."""
    def git(*arguments):
        return subprocess.run(["git", *arguments], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=10, check=True).stdout.strip()
    try:
        return git("rev-parse", "--short", "HEAD") + ("+modifié" if git("status", "--porcelain", "--untracked-files=no") else "")
    except (OSError, subprocess.SubprocessError):
        return ""


def _numbers(value, prefix=""):
    if isinstance(value, bool):
        return
    if isinstance(value, (int, float)):
        yield prefix.strip("/").replace("@", "_at_")[:240], float(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _numbers(item, f"{prefix}/{key}")


def _flat(value, prefix=""):
    """Paramètres imbriqués sous la forme « dataset.version » ; les listes ne sont pas des paramètres."""
    for key, item in value.items():
        if isinstance(item, dict):
            yield from _flat(item, f"{prefix}{key}.")
        elif item is not None and not isinstance(item, list):
            yield f"{prefix}{key}".replace("(", "").replace(")", ""), str(item)[:500]


def summarize(record):
    """(paramètres, [(mesure, valeur, étape)]) d’un rapport, ou une erreur si son type est inconnu."""
    kind = record.get("kind")
    if kind not in EXPERIMENTS:
        raise ValueError(f"Type de rapport inconnu : {kind}")
    if kind == "scenario-evaluation":
        params = {k: record[k] for k in ("with_model", "text_only", "scenarios", "regraded") if k in record}
        used = {}
        for detail in record.get("details", []):
            for name, version in (detail.get("versions") or {}).items():
                used.setdefault(name, Counter())[str(version)] += 1
        # Un relais entre modèles pendant l’essai donne plusieurs valeurs : toutes sont citées, la plus fréquente d’abord.
        params |= {f"version.{name}": ", ".join(v for v, _ in found.most_common()) for name, found in used.items()}
        source, metrics = record["metrics"], []
        metrics += [("passed_rate", source["passed"], 0), ("passed_count", round(source["passed"] * record["scenarios"]), 0)]
        for group, label in (("by_category", "category"), ("by_check", "check")):
            metrics += [(f"{label}/{name}", v["passed"] / v["n"], 0) for name, v in source[group].items() if v["n"]]
        metrics += [(name, source[name], 0) for name in ("seconds_median", "seconds_p95") if source.get(name) is not None]
        metrics += [(f"answers/{name}", n, 0) for name, n in source.get("by_model", {}).items()]
    else:
        params = {k: record[k] for k in ("split", "provisional", "base_model", "models", "dataset", "params", "best_epoch", "rank_fusion_k",
                                         "device", "environment") if k in record}
        metrics = [(name, value, 0) for key in ("configurations", "finetuned_vs_original", "finetuned_vs_hybrid", "metrics")
                   for name, value in _numbers({key: record.get(key) or {}})]
        for epoch in record.get("history", []):
            metrics += [(name, value, int(epoch["epoch"])) for name, value in _numbers({k: v for k, v in epoch.items() if k != "epoch"})]
    return dict(_flat(params)), [(re.sub(r"[^\w\-. /:]", "_", name), float(value), step) for name, value, step in metrics]


def _created(record, path):
    found = STAMP.search(str(record.get("created") or "")) or STAMP.search(Path(path).name)
    if not found:
        return int(time.time() * 1000)
    return int(datetime.strptime(found[1], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp() * 1000)


def _client():
    # Ni statistiques d’usage envoyées à l’éditeur, ni longue attente quand le serveur est arrêté.
    for name, value in (("MLFLOW_DISABLE_TELEMETRY", "true"), ("MLFLOW_HTTP_REQUEST_MAX_RETRIES", "1"), ("MLFLOW_HTTP_REQUEST_TIMEOUT", "15")):
        os.environ.setdefault(name, value)
    from mlflow.tracking import MlflowClient
    return MlflowClient(tracking_uri=os.environ["MLFLOW_TRACKING_URI"])


def record_run(client, record, name, path):
    """Crée l’exécution et renvoie son identifiant, ou None si ce fichier est déjà importé."""
    from mlflow.entities import Metric, Param, RunTag
    params, metrics = summarize(record)
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    title = EXPERIMENTS[record["kind"]]
    experiment = client.get_experiment_by_name(title)
    experiment_id = experiment.experiment_id if experiment else client.create_experiment(title)
    if client.search_runs([experiment_id], f"tags.report_sha256 = '{digest}' and attributes.status = 'FINISHED'", max_results=1):
        return None
    created = _created(record, path)
    tags = {"kind": record["kind"], "report": Path(path).name, "code": str(record.get("code") or "inconnu"),
            "human_review": "non"}  # Aucun rapport automatique ne vaut une notation par une personne.
    run_id = client.create_run(experiment_id, start_time=created, run_name=name).info.run_id
    try:
        client.log_batch(run_id, params=[Param(k, v) for k, v in params.items()], tags=[RunTag(k, v) for k, v in tags.items()])
        for start in range(0, len(metrics), 500):
            client.log_batch(run_id, metrics=[Metric(k, v, created, step) for k, v, step in metrics[start:start + 500]])
        client.log_artifact(run_id, str(path))
        client.set_tag(run_id, "report_sha256", digest)
        client.set_terminated(run_id, "FINISHED", end_time=created)
    except Exception:
        client.set_terminated(run_id, "FAILED")
        raise
    return run_id


def log_run(record, name, path):
    if not os.getenv("MLFLOW_TRACKING_URI"):
        return False
    try:
        record_run(_client(), record, name, path)
        return True
    except Exception as exc:  # Un serveur de suivi arrêté ne doit pas perdre une évaluation.
        log.warning("MLflow indisponible : %s. Le rapport reste dans %s ; il pourra être importé plus tard.", type(exc).__name__, Path(path).name)
        return False


def main():
    parser = argparse.ArgumentParser(description="Importer des rapports dans MLflow.")
    parser.add_argument("reports", nargs="*", type=Path)
    args = parser.parse_args()
    if not os.getenv("MLFLOW_TRACKING_URI"):
        raise SystemExit("Définir MLFLOW_TRACKING_URI dans .env, par exemple http://127.0.0.1:5000.")
    paths = args.reports or sorted([*(data_dir() / "finetune" / "runs").glob("*.json"), *(data_dir() / "evaluation").glob("*.json")])
    try:
        client = _client()
    except ImportError:
        raise SystemExit("Client MLflow absent : lancer d’abord  .\\mlflow.ps1 -Install") from None
    for path in paths:
        record = json.loads(path.read_text(encoding="utf-8"))
        run_id = record_run(client, record, path.stem, path)
        print(f"{path.name} : {'importé' if run_id else 'déjà présent'}")


if __name__ == "__main__":
    main()
