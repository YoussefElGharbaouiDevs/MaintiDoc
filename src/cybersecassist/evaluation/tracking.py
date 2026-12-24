"""Copie des métriques dans MLflow, si MLFLOW_TRACKING_URI est défini. Le fichier JSON reste la référence."""
import logging
import os


def _numbers(value, prefix=""):
    if isinstance(value, bool):
        return
    if isinstance(value, (int, float)):
        yield prefix.strip("/").replace("@", "_at_")[:240], float(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _numbers(item, f"{prefix}/{key}")


def log_run(record, name, path):
    if not os.getenv("MLFLOW_TRACKING_URI"):
        return False
    try:
        import mlflow
        mlflow.set_experiment("cybersecassist")
        with mlflow.start_run(run_name=name):
            mlflow.log_params({k: str(v)[:250] for k, v in (record.get("params") or record.get("models") or {}).items()})
            mlflow.log_metrics({k: v for k, v in _numbers({k: record[k] for k in ("configurations", "metrics", "history") if isinstance(record.get(k), dict)})})
            mlflow.log_artifact(str(path))
        return True
    except Exception as exc:  # Un serveur de suivi arrêté ne doit pas perdre une évaluation.
        logging.getLogger("cybersecassist").warning("MLflow indisponible : %s", type(exc).__name__)
        return False
