"""Affinage du reranker (conception §12) : boucle PyTorch simple, sans dépendance de plus.

Chaque triplet d’entraînement donne une paire positive et ses négatifs difficiles ; perte d’entropie croisée
binaire, le positif pondéré par le nombre de négatifs. Après chaque époque, nDCG@5 sur la validation (mêmes
métriques que evaluate.py) ; le meilleur état est gardé, l’époque 0 étant le modèle d’origine. Si aucune
époque ne fait mieux, la fiche du modèle le dit. GPU utilisé s’il est disponible (bf16 si possible).

  python -m cybersecassist.finetune.train [--epochs 2] [--batch-size 16] [--unreviewed]
"""
import argparse
import copy
import json
import platform
import random
import time
from datetime import datetime, timezone
from pathlib import Path

from cybersecassist.finetune.dataset import DATASET_VERSION, NEGATIVES, dataset_dir, final_triplets
from cybersecassist.finetune.evaluate import (BASE_RERANKER, BASE_RERANKER_REVISION, METRICS, TEXT_CHARS,
                                              data_fingerprint, load_reranker, mean, per_question, score,
                                              write_run)
from cybersecassist.settings import data_dir


def training_pairs(triplets):
    pairs = []
    for triplet in triplets:
        pairs.append((triplet["query"], triplet["positive"]["text"][:TEXT_CHARS], 1.0))
        pairs.extend((triplet["query"], negative["text"][:TEXT_CHARS], 0.0) for negative in triplet["negatives"])
    return pairs


def validate(model, triplets):
    scores = score(model, triplets)
    result = {}
    for mode in ("rerank", "fusion"):
        rows = per_question(triplets, scores, mode)
        result[mode] = {m: round(mean(rows, m), 4) for m in METRICS}
    return result


def native_bf16(device):
    """bf16 seulement si la carte le gère : par défaut PyTorch répond oui aussi pour une émulation lente (T4)."""
    import torch
    return device.type == "cuda" and torch.cuda.is_bf16_supported(including_emulation=False)


def train(triplets, validation, output, epochs=2, batch_size=16, learning_rate=2e-5, warmup=0.1,
          max_length=512, seed=12, device=None, base=BASE_RERANKER, progress=print):
    import torch
    from transformers import get_linear_schedule_with_warmup

    random.seed(seed)
    torch.manual_seed(seed)
    model = load_reranker(base, device)
    device = model.device
    network, tokenizer = model.model, model.tokenizer
    pairs = training_pairs(triplets)
    steps = epochs * ((len(pairs) + batch_size - 1) // batch_size)
    optimizer = torch.optim.AdamW(network.parameters(), lr=learning_rate, weight_decay=0.01)
    schedule = get_linear_schedule_with_warmup(optimizer, int(warmup * steps), steps)
    loss_fn = torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor(float(NEGATIVES), device=device))
    bf16 = native_bf16(device)

    history = [{"epoch": 0, "validation": validate(model, validation), "seconds": 0}]
    progress(f"epoch 0 (original) validation {history[0]['validation']}")
    best_epoch, best = 0, history[0]["validation"]["rerank"]["ndcg@5"]
    best_state = copy.deepcopy(network.state_dict())
    started = time.monotonic()
    step = 0
    for epoch in range(1, epochs + 1):
        network.train()
        random.shuffle(pairs)
        total = 0.0
        for start in range(0, len(pairs), batch_size):
            batch = pairs[start:start + batch_size]
            features = tokenizer([q for q, _, _ in batch], [p for _, p, _ in batch], padding=True,
                                 truncation="only_second", max_length=max_length, return_tensors="pt").to(device)
            labels = torch.tensor([label for _, _, label in batch], device=device)
            with torch.autocast(device.type, dtype=torch.bfloat16, enabled=bf16):
                logits = network(**features).logits.view(-1)
            loss = loss_fn(logits.float(), labels)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(network.parameters(), 1.0)
            optimizer.step()
            schedule.step()
            optimizer.zero_grad()
            total += loss.item()
            step += 1
            if step % 50 == 0:
                progress(f"epoch {epoch} step {step}/{steps} loss {total / ((start // batch_size) + 1):.4f} "
                         f"{time.monotonic() - started:.0f}s")
        network.eval()
        record = {"epoch": epoch, "train_loss": round(total / max(1, (len(pairs) + batch_size - 1) // batch_size), 4),
                  "validation": validate(model, validation), "seconds": round(time.monotonic() - started)}
        history.append(record)
        progress(f"epoch {epoch} validation {record['validation']}")
        if record["validation"]["rerank"]["ndcg@5"] > best:
            best_epoch, best = epoch, record["validation"]["rerank"]["ndcg@5"]
            best_state = copy.deepcopy(network.state_dict())
    network.load_state_dict(best_state)
    Path(output).mkdir(parents=True, exist_ok=True)
    model.save(str(output))
    return {"best_epoch": best_epoch, "history": history, "pairs": len(pairs), "steps": steps,
            "device": str(device), "bf16": bf16, "seconds": round(time.monotonic() - started)}


def main():
    parser = argparse.ArgumentParser(description="Affiner le reranker sur le jeu de données relu.")
    parser.add_argument("--data", help=f"dossier du jeu de données (défaut : data/finetune/{DATASET_VERSION})")
    parser.add_argument("--output", help="dossier du modèle (défaut : data/models/reranker-<version>-<date>)")
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--limit", type=int, help="nombre maximal de triplets d’entraînement (essai)")
    parser.add_argument("--unreviewed", action="store_true", help="valider sur des questions non relues (essai)")
    parser.add_argument("--device", help="cuda ou cpu (défaut : cuda si disponible)")
    args = parser.parse_args()
    folder = Path(args.data or dataset_dir())
    kept, report = final_triplets(folder, require_review=not args.unreviewed)
    triplets = [t for t in kept if t["split"] == "train"][:args.limit]
    validation = [t for t in kept if t["split"] == "validation" and t.get("candidates")]
    if not triplets or not validation:
        raise SystemExit(f"Données insuffisantes ({report}). Relire la validation, ou --unreviewed pour un essai.")
    stamp = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    output = Path(args.output or data_dir() / "models" / f"reranker-{DATASET_VERSION}-{stamp}")
    params = {"epochs": args.epochs, "batch_size": args.batch_size, "learning_rate": args.learning_rate,
              "max_length": args.max_length, "negatives": NEGATIVES, "loss": "BCEWithLogits, pos_weight=negatives",
              "warmup": 0.1, "weight_decay": 0.01, "seed": 12, "selection": "validation rerank nDCG@5"}
    result = train(triplets, validation, output, epochs=args.epochs, batch_size=args.batch_size,
                   learning_rate=args.learning_rate, max_length=args.max_length, device=args.device)
    import torch
    import transformers
    card = {"kind": "reranker-training", "created": stamp, "provisional": args.unreviewed,
            "base_model": f"{BASE_RERANKER}@{BASE_RERANKER_REVISION}",
            "dataset": {"version": DATASET_VERSION, "sha256": data_fingerprint(folder), "report": report,
                        "train_questions": len(triplets), "validation_questions": len(validation)},
            "params": params, **result,
            "improved": result["best_epoch"] > 0,
            "environment": {"python": platform.python_version(), "torch": torch.__version__,
                            "transformers": transformers.__version__,
                            "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None},
            "licences": "Trained on excerpts of MITRE ATT&CK (MITRE licence: keep the copyright notice), "
                        "OWASP Top 10 (CC BY-SA 4.0), NIST and CISA publications; see corpus/manifest.yaml."}
    (output / "reranker_card.json").write_text(json.dumps(card, ensure_ascii=False, indent=1), encoding="utf-8")
    path = write_run({**card, "output": str(output)}, "train")
    print(f"best epoch {result['best_epoch']} → {output}")
    if not card["improved"]:
        print("Aucune époque ne dépasse le modèle d’origine sur la validation : le dossier contient le modèle d’origine.")
    print("run:", path)


if __name__ == "__main__":
    main()
