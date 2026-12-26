"""Comparaison des rerankers (conception §12) : sans reranker, reranker d’origine, reranker affiné.

Chaque question de validation ou de test porte ses candidats hybrides dans l’ordre (dataset.build) : on
mesure l’ordre hybride seul, puis chaque reranker seul (« rerank ») et fusionné avec le rang des candidats,
ancien classement de l’application (« fusion »). Fonctionne sans index ni corpus : seuls les JSONL.

Métriques, sur les candidats de chaque question (pertinents = passage attendu, passages de la même unité,
négatifs marqués « aussi correct » à la relecture) :
  nDCG@5   gain binaire, idéal calculé sur les pertinents présents parmi les candidats ;
  MRR@10   inverse du rang du premier pertinent, 0 au-delà de 10 ;
  Recall@5 part des pertinents dans les 5 premiers, sur min(nombre de pertinents, 5).
"""
import argparse
import hashlib
import json
import math
import platform
import random
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from cybersecassist.finetune.dataset import ATTACK, DATASET_VERSION, dataset_dir, final_triplets
from cybersecassist.settings import BASE_RERANKER, data_dir

BASE_RERANKER_REVISION = "1427fd652930e4ba29e8149678df786c240d8825"
TEXT_CHARS = 2000  # Comme l’application : embed_text(chunk)[:2000].
METRICS = ("ndcg@5", "mrr@10", "recall@5")
RANK_FUSION_K = 20


def ndcg(ranked, relevant, k=5):
    gain = sum(1 / math.log2(rank + 2) for rank, item in enumerate(ranked[:k]) if item in relevant)
    ideal = sum(1 / math.log2(rank + 2) for rank in range(min(len(relevant), k)))
    return gain / ideal if ideal else 0.0


def mrr(ranked, relevant, k=10):
    return next((1 / (rank + 1) for rank, item in enumerate(ranked[:k]) if item in relevant), 0.0)


def recall(ranked, relevant, k=5):
    return len(set(ranked[:k]) & relevant) / min(len(relevant), k) if relevant else 0.0


def measure(ranked, relevant):
    return {"ndcg@5": ndcg(ranked, relevant), "mrr@10": mrr(ranked, relevant), "recall@5": recall(ranked, relevant)}


def load_reranker(name, device=None):
    import torch
    from sentence_transformers import CrossEncoder
    device = device or ("cuda" if torch.cuda.is_available() else "cpu")
    revision = BASE_RERANKER_REVISION if name == BASE_RERANKER else None
    return CrossEncoder(str(name), device=device, revision=revision)


def score(model, triplets, batch_size=64):
    """Scores du cross-encoder pour tous les candidats, une liste par question."""
    pairs = [(t["query"], c["text"][:TEXT_CHARS]) for t in triplets for c in t["candidates"]]
    flat = list(model.predict(pairs, batch_size=batch_size, show_progress_bar=False)) if pairs else []
    scores, start = [], 0
    for triplet in triplets:
        scores.append(flat[start:start + len(triplet["candidates"])])
        start += len(triplet["candidates"])
    return scores


def fuse_rankings(records, rerank_scores, k=RANK_FUSION_K):
    """RRF du rang des candidats et du rang du reranker : ancien classement de l’application, gardé pour comparaison."""
    rerank_rank = {i: rank for rank, i in enumerate(sorted(range(len(records)), key=lambda i: -float(rerank_scores[i])))}
    order = sorted(range(len(records)), key=lambda i: -(1 / (k + i) + 1 / (k + rerank_rank[i])))
    return [records[i] for i in order]


def ranking(triplet, scores=None, mode="hybrid"):
    ids = [c["id"] for c in triplet["candidates"]]
    if mode == "hybrid":
        return ids
    if mode == "rerank":
        return [ids[i] for i in sorted(range(len(ids)), key=lambda i: (-float(scores[i]), i))]
    return fuse_rankings(ids, scores, RANK_FUSION_K)


def per_question(triplets, scores=None, mode="hybrid"):
    rows = []
    for index, triplet in enumerate(triplets):
        relevant = set(triplet["relevant"]) & {c["id"] for c in triplet["candidates"]}
        rows.append(measure(ranking(triplet, scores[index] if scores else None, mode), relevant))
    return rows


def mean(rows, metric):
    return sum(r[metric] for r in rows) / len(rows) if rows else 0.0


def summary(rows, triplets):
    """Moyennes globales, puis par langue et par source."""
    result = {"all": {m: round(mean(rows, m), 4) for m in METRICS}, "n": len(rows)}
    for row_key, name in (("guides", False), ("attack", True)):  # Une moyenne globale cacherait une baisse sur les guides.
        group = [row for row, triplet in zip(rows, triplets) if (triplet["source_id"] == ATTACK) == name]
        result[row_key] = {**{m: round(mean(group, m), 4) for m in METRICS}, "n": len(group)}
    for key in ("language", "source_id"):
        groups = defaultdict(list)
        for row, triplet in zip(rows, triplets):
            groups[triplet[key]].append(row)
        result[key] = {name: {**{m: round(mean(g, m), 4) for m in METRICS}, "n": len(g)} for name, g in sorted(groups.items())}
    return result


def paired_bootstrap(better, worse, metric="ndcg@5", rounds=2000, seed=12):
    """Écart moyen et intervalle à 95 % par rééchantillonnage apparié des questions."""
    rng = random.Random(seed)
    differences = [b[metric] - w[metric] for b, w in zip(better, worse)]
    if not differences:
        return {"difference": 0.0, "low": 0.0, "high": 0.0}
    means = sorted(sum(rng.choice(differences) for _ in differences) / len(differences) for _ in range(rounds))
    return {"difference": round(sum(differences) / len(differences), 4),
            "low": round(means[int(0.025 * rounds)], 4), "high": round(means[int(0.975 * rounds) - 1], 4)}


def compare(triplets, rerankers):
    """rerankers : {nom: modèle CrossEncoder (ou objet avec predict)}. Renvoie résumés et comparaisons."""
    per = {"hybrid": per_question(triplets)}
    for name, model in rerankers.items():
        scores = score(model, triplets)
        per[f"{name}/rerank"] = per_question(triplets, scores, "rerank")
        per[f"{name}/fusion"] = per_question(triplets, scores, "fusion")
    results = {"configurations": {name: summary(rows, triplets) for name, rows in per.items()}}
    if {"original", "finetuned"} <= set(rerankers):
        results["finetuned_vs_original"] = {mode: {m: paired_bootstrap(per[f"finetuned/{mode}"], per[f"original/{mode}"], m)
                                                   for m in METRICS} for mode in ("rerank", "fusion")}
        results["finetuned_vs_original_by_family"] = {}
        for name, attack in (("guides", False), ("attack", True)):
            keep = [i for i, t in enumerate(triplets) if (t["source_id"] == ATTACK) == attack]
            results["finetuned_vs_original_by_family"][name] = paired_bootstrap(
                [per["finetuned/rerank"][i] for i in keep], [per["original/rerank"][i] for i in keep])
        results["finetuned_vs_hybrid"] = {mode: paired_bootstrap(per[f"finetuned/{mode}"], per["hybrid"])
                                          for mode in ("rerank", "fusion")}
    return results


def data_fingerprint(folder):
    digest = hashlib.sha256()
    for name in ("triplets.jsonl", "reviews.jsonl"):
        path = Path(folder) / name
        digest.update(path.read_bytes() if path.exists() else b"")
    return digest.hexdigest()


def write_run(record, name):
    """Un fichier JSON par exécution : paramètres, métriques, versions, copié dans MLflow s’il est configuré."""
    folder = data_dir() / "finetune" / "runs"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{name}.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8")
    from cybersecassist.evaluation.tracking import log_run
    log_run(record, name, path)
    return path


def main():
    parser = argparse.ArgumentParser(description="Comparer les rerankers sur la validation ou le test.")
    parser.add_argument("--model", help="dossier du reranker affiné (sinon : hybride et reranker d’origine seulement)")
    parser.add_argument("--split", default="test", choices=["validation", "test"])
    parser.add_argument("--data", help=f"dossier du jeu de données (défaut : data/finetune/{DATASET_VERSION})")
    parser.add_argument("--unreviewed", action="store_true", help="inclure les questions non relues (essai, résultat provisoire)")
    parser.add_argument("--device", help="cuda ou cpu (défaut : cuda si disponible)")
    args = parser.parse_args()
    folder = Path(args.data or dataset_dir())
    kept, report = final_triplets(folder, require_review=not args.unreviewed)
    triplets = [t for t in kept if t["split"] == args.split and t.get("candidates")]
    if not triplets:
        raise SystemExit(f"Aucune question {args.split} utilisable ({report}). Relire d’abord, ou --unreviewed pour un essai.")
    rerankers = {"original": load_reranker(BASE_RERANKER, args.device)}
    if args.model:
        rerankers["finetuned"] = load_reranker(args.model, args.device)
    results = compare(triplets, rerankers)
    import torch
    record = {"kind": "reranker-evaluation", "split": args.split, "provisional": args.unreviewed,
              "dataset": {"version": folder.name, "sha256": data_fingerprint(folder), "report": report,
                          "questions": len(triplets)},
              "models": {"original": f"{BASE_RERANKER}@{BASE_RERANKER_REVISION}", "finetuned": args.model},
              "rank_fusion_k": RANK_FUSION_K, "environment": {"python": platform.python_version(),
                                                              "torch": torch.__version__,
                                                              "device": str(rerankers["original"].device)},
              **results}
    path = write_run(record, f"evaluate-{args.split}")
    for name, values in results["configurations"].items():
        print(f"{name:20}", "  ".join(f"{m} {values['all'][m]:.3f}" for m in METRICS), f"(n={values['n']})")
    for mode, values in results.get("finetuned_vs_original", {}).items():
        gap = values["ndcg@5"]
        print(f"fine-tuned − original ({mode}) nDCG@5 {gap['difference']:+.3f} [{gap['low']:+.3f}, {gap['high']:+.3f}]")
    for name, gap in results.get("finetuned_vs_original_by_family", {}).items():
        print(f"  {name:8} nDCG@5 {gap['difference']:+.3f} [{gap['low']:+.3f}, {gap['high']:+.3f}]")
    if args.model:
        overall, guides = results["finetuned_vs_original"]["rerank"]["ndcg@5"], results["finetuned_vs_original_by_family"]["guides"]
        reached = overall["low"] > 0 and guides["difference"] >= 0
        print("Objectif atteint : gain certain à 95 % et pas de baisse sur les guides." if reached
              else "Objectif NON atteint : le rapport doit le dire.")
    print("run:", path)


if __name__ == "__main__":
    main()
