"""Shared helpers for every anomaly detector: data loading, thresholds,
metrics, charts and the detector comparison summary.

Convention: a higher score always means "more anomalous".
"""
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from src import config as C
from src.data_loader import load_df, save_df

CATEGORY_ORDER = ["DDoS", "DoS", "Mirai", "Recon", "Spoofing", "Web", "BruteForce"]
MODEL_NAMES = {"autoencoder": "Autoencoder", "pca": "PCA reconstruction",
               "iforest": "Isolation Forest", "ocsvm": "One-Class SVM"}


# ---------------------------------------------------------------- data
def features() -> list[str]:
    return json.loads((C.MODELS_DIR / "features.json").read_text())


def load_split(name: str) -> pd.DataFrame:
    return load_df(C.PROCESSED_DIR / name)


def xy(df: pd.DataFrame, feats: list[str]):
    return df[feats].to_numpy(dtype=np.float32), df["category"].to_numpy()


# ---------------------------------------------------------- threshold
def pick_threshold(val_scores: np.ndarray, pct: float = C.THRESHOLD_PERCENTILE) -> float:
    return float(np.percentile(val_scores, pct))


def update_thresholds(model_key: str, threshold: float) -> None:
    path = C.MODELS_DIR / "thresholds.json"
    data = json.loads(path.read_text()) if path.exists() else {}
    data[model_key] = {"threshold": threshold, "percentile": C.THRESHOLD_PERCENTILE}
    path.write_text(json.dumps(data, indent=2))


# ------------------------------------------------------------- metrics
def evaluate(model_key: str, val_scores: np.ndarray, test_scores: np.ndarray,
             test_cat: np.ndarray, threshold: float, extra: dict | None = None) -> dict:
    is_attack = test_cat != "Benign"
    flagged = test_scores > threshold
    tp = int(np.sum(flagged & is_attack))
    fp = int(np.sum(flagged & ~is_attack))
    fn = int(np.sum(~flagged & is_attack))
    tn = int(np.sum(~flagged & ~is_attack))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    per_cat = {c: float(np.mean(flagged[test_cat == c]))
               for c in CATEGORY_ORDER if np.any(test_cat == c)}

    # Threshold trade-off: what happens at other percentiles of normal validation scores
    sweep = []
    for pct in (90, 95, 97, 98, 99, 99.5, 99.9):
        t = float(np.percentile(val_scores, pct))
        f = test_scores > t
        sweep.append({"percentile": pct, "threshold": t,
                      "false_alarm_rate": float(np.mean(f[~is_attack])),
                      "detection_rate": float(np.mean(f[is_attack]))})

    res = {
        "model": model_key,
        "threshold": threshold,
        "threshold_percentile": C.THRESHOLD_PERCENTILE,
        "detection_rate": recall,                       # share of attacks caught
        "false_alarm_rate": fp / (fp + tn) if fp + tn else 0.0,  # share of normal flagged
        "precision": precision,
        "f1": f1,
        "roc_auc": float(roc_auc_score(is_attack, test_scores)),
        "pr_auc": float(average_precision_score(is_attack, test_scores)),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "per_category_detection": per_cat,
        "threshold_sweep": sweep,
    }
    if extra:
        res.update(extra)
    C.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (C.RESULTS_DIR / f"{model_key}.json").write_text(json.dumps(res, indent=2))
    return res


def print_result(res: dict) -> None:
    name = MODEL_NAMES.get(res["model"], res["model"])
    print(f"\n=== {name} ===")
    print(f"Threshold ({res['threshold_percentile']}th pct of normal val): {res['threshold']:.5f}")
    print(f"Detection rate (attacks caught): {res['detection_rate']:.1%}")
    print(f"False alarm rate (normal flagged): {res['false_alarm_rate']:.2%}")
    print(f"Precision {res['precision']:.3f} | F1 {res['f1']:.3f} | "
          f"ROC-AUC {res['roc_auc']:.3f} | PR-AUC {res['pr_auc']:.3f}")
    print("Detection rate per category:")
    for c, v in res["per_category_detection"].items():
        print(f"  {c:<11} {v:6.1%}")


# ----------------------------------------------------- score storage
def save_test_scores(model_key: str, test_scores: np.ndarray, test_df: pd.DataFrame) -> None:
    """Keep one table with every model's score per test row (used by the classifier, evaluation and dashboard)."""
    base = C.PROCESSED_DIR / "scores_test"
    try:
        table = load_df(base)
        if len(table) != len(test_df):
            raise ValueError
    except (FileNotFoundError, ValueError, OSError):
        table = test_df[[C.LABEL_COL, "category"]].reset_index(drop=True).copy()
    table[f"score_{model_key}"] = test_scores.astype(np.float32)
    save_df(table, base)


# --------------------------------------------------------------- charts
def plot_score_hist(model_key: str, test_scores: np.ndarray, test_cat: np.ndarray,
                    threshold: float) -> None:
    C.FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    s = np.asarray(test_scores, dtype=np.float64)
    shift = max(0.0, -float(s.min())) + 1e-9          # make positive for log scale
    v, t = np.log10(s + shift), np.log10(threshold + shift)
    fig, ax = plt.subplots(figsize=(8, 4))
    bins = np.linspace(np.percentile(v, 0.1), np.percentile(v, 99.9), 80)
    ax.hist(v[test_cat == "Benign"], bins=bins, alpha=0.6, density=True,
            label="Normal", color="#4C72B0")
    ax.hist(v[test_cat != "Benign"], bins=bins, alpha=0.6, density=True,
            label="Attack", color="#DD8452")
    ax.axvline(t, color="black", ls="--", lw=1.5, label="Threshold")
    ax.set_xlabel("Anomaly score (log10)")
    ax.set_ylabel("Density")
    ax.set_title(f"{MODEL_NAMES.get(model_key, model_key)}: test scores")
    ax.legend()
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / f"score_hist_{model_key}.png", dpi=150)
    plt.close(fig)


def plot_loss_curve(history: dict) -> None:
    C.FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    ep = range(1, len(history["train_loss"]) + 1)
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.plot(ep, history["train_loss"], marker="o", label="Train (normal)")
    ax.plot(ep, history["val_loss"], marker="o", label="Validation (normal)")
    ax.set_xlabel("Epoch")
    ax.set_ylabel("Reconstruction error (MSE)")
    ax.set_title("Autoencoder training")
    ax.legend()
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / "ae_training_loss.png", dpi=150)
    plt.close(fig)


# ------------------------------------------------------------- summary
def write_summary() -> None:
    """Combine every model's JSON into reports/detection_results.md + comparison charts."""
    results = []
    for key in MODEL_NAMES:
        p = C.RESULTS_DIR / f"{key}.json"
        if p.exists():
            results.append(json.loads(p.read_text()))
    if not results:
        return

    L = ["# Anomaly detector comparison", "",
         f"Every model is trained on **normal traffic only**. Its alarm threshold is the "
         f"{C.THRESHOLD_PERCENTILE:g}th percentile of scores on normal validation traffic. "
         "All numbers are on the held-out test set.", "",
         "| Model | Detection rate | False alarm rate | Precision | F1 | ROC-AUC | PR-AUC |",
         "|---|---|---|---|---|---|---|"]
    for r in results:
        L.append(f"| {MODEL_NAMES[r['model']]} | {r['detection_rate']:.1%} | "
                 f"{r['false_alarm_rate']:.2%} | {r['precision']:.3f} | {r['f1']:.3f} | "
                 f"{r['roc_auc']:.3f} | {r['pr_auc']:.3f} |")

    L += ["", "## Detection rate per attack category", "",
          "| Category | " + " | ".join(MODEL_NAMES[r["model"]] for r in results) + " |",
          "|---|" + "---|" * len(results)]
    for c in CATEGORY_ORDER:
        if all(c in r["per_category_detection"] for r in results):
            L.append(f"| {c} | " + " | ".join(f"{r['per_category_detection'][c]:.1%}"
                                              for r in results) + " |")

    L += ["", "## Threshold trade-off (lower threshold = more attacks caught, more false alarms)", ""]
    for r in results:
        L += [f"**{MODEL_NAMES[r['model']]}**", "",
              "| Percentile | False alarm rate | Detection rate |", "|---|---|---|"]
        L += [f"| {s['percentile']} | {s['false_alarm_rate']:.2%} | {s['detection_rate']:.1%} |"
              for s in r["threshold_sweep"]]
        L.append("")

    ae = next((r for r in results if r["model"] == "autoencoder"), None)
    if ae and "training" in ae:
        t = ae["training"]
        L += ["## Autoencoder training", "",
              f"- Epochs run: {t['epochs_run']} (device: {t['device']})",
              f"- Best validation loss: {t['best_val_loss']:.5f}",
              f"- Training time: {t['train_seconds']:.0f} s", ""]
    (C.REPORTS_DIR / "detection_results.md").write_text("\n".join(L) + "\n")

    # Comparison chart: detection per category, grouped by model
    cats = [c for c in CATEGORY_ORDER if all(c in r["per_category_detection"] for r in results)]
    x = np.arange(len(cats))
    w = 0.8 / len(results)
    colors = ["#4C72B0", "#DD8452", "#55A868", "#C44E52"]
    fig, ax = plt.subplots(figsize=(10, 4.5))
    for i, r in enumerate(results):
        ax.bar(x + i * w - 0.4 + w / 2, [r["per_category_detection"][c] * 100 for c in cats],
               w, label=MODEL_NAMES[r["model"]], color=colors[i % 4])
    ax.set_xticks(x, cats)
    ax.set_ylabel("Attacks detected (%)")
    ax.set_ylim(0, 105)
    ax.set_title(f"Detection rate per attack category (threshold = {C.THRESHOLD_PERCENTILE:g}th pct of normal)")
    ax.legend(ncol=2, fontsize=8, loc="upper right")
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / "detection_by_category.png", dpi=150)
    plt.close(fig)
    print(f"\nSummary written to {C.REPORTS_DIR / 'detection_results.md'}")
