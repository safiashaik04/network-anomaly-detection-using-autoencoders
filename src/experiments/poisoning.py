"""Data-poisoning test.

The autoencoder assumes its "normal" training data is clean. Here we secretly
mix attack traffic into it, retrain, and measure how much detection drops.
  - Random poisoning: 1%, 5%, 10% of training rows are random attacks
  - Targeted poisoning: an attacker's own botnet (Mirai) was active while the
    normal data was collected -> does the model learn to ignore Mirai?
The threshold is still set on CLEAN normal validation data (best case for the
defender); results are on the usual test set.

Run:  python -m src.experiments.poisoning     (about 3-6 minutes, 6 retrains)
"""
import json
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src import config as C
from src import detection as D
from src.models.autoencoder import feature_errors, train_autoencoder


def poison(X_clean: np.ndarray, X_attack: np.ndarray, level: float, rng) -> np.ndarray:
    """Replace a share `level` of the training set with attack rows (same total size)."""
    if level <= 0:
        return X_clean
    n_bad = int(round(level * len(X_clean)))
    keep = rng.choice(len(X_clean), len(X_clean) - n_bad, replace=False)
    bad = rng.choice(len(X_attack), n_bad, replace=len(X_attack) < n_bad)
    out = np.concatenate([X_clean[keep], X_attack[bad]])
    return out[rng.permutation(len(out))]


def run(name, X_tr, X_va, X_te, cat_te) -> dict:
    t0 = time.time()
    model, hist = train_autoencoder(X_tr, X_va, verbose=False)
    val_s = feature_errors(model, X_va).mean(axis=1)
    te_s = feature_errors(model, X_te).mean(axis=1)
    thr = D.pick_threshold(val_s)
    fl = te_s > thr
    att = cat_te != "Benign"
    res = {"scenario": name,
           "detection_rate": float(fl[att].mean()),
           "false_alarm_rate": float(fl[~att].mean()),
           "per_category_detection": {c: float(fl[cat_te == c].mean()) for c in D.CATEGORY_ORDER},
           "epochs": hist["epochs_run"], "seconds": time.time() - t0}
    print(f"{name:<28} detection {res['detection_rate']:6.1%} | false alarms "
          f"{res['false_alarm_rate']:5.2%} | Mirai {res['per_category_detection']['Mirai']:6.1%} "
          f"| {res['epochs']} epochs, {res['seconds']:.0f}s")
    return res


def main() -> None:
    rng = np.random.default_rng(C.SEED)
    feats = D.features()
    X_tr, _ = D.xy(D.load_split("benign_train"), feats)
    X_va, _ = D.xy(D.load_split("benign_val"), feats)
    X_te, cat_te = D.xy(D.load_split("test"), feats)
    att_df = D.load_split("attack_train")          # never overlaps the test set
    X_att_all, cat_att = D.xy(att_df, feats)
    X_att_target = X_att_all[cat_att == C.POISON_TARGETED_CATEGORY]

    results = []
    for lvl in C.POISON_LEVELS:
        name = "Clean (no poisoning)" if lvl == 0 else f"Random attacks {lvl:.0%}"
        results.append(run(name, poison(X_tr, X_att_all, lvl, rng), X_va, X_te, cat_te)
                       | {"type": "random", "level": lvl})
    for lvl in C.POISON_TARGETED_LEVELS:
        name = f"Targeted {C.POISON_TARGETED_CATEGORY} {lvl:.0%}"
        results.append(run(name, poison(X_tr, X_att_target, lvl, rng), X_va, X_te, cat_te)
                       | {"type": "targeted", "level": lvl})

    C.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (C.RESULTS_DIR / "poisoning.json").write_text(json.dumps(
        {"targeted_category": C.POISON_TARGETED_CATEGORY, "results": results}, indent=2))

    # Chart: detection per category for each scenario
    df = pd.DataFrame([r["per_category_detection"] | {"Overall": r["detection_rate"]}
                       for r in results], index=[r["scenario"] for r in results])
    cols = ["Overall"] + D.CATEGORY_ORDER
    fig, ax = plt.subplots(figsize=(11, 4.8))
    x = np.arange(len(cols))
    w = 0.8 / len(df)
    palette = ["#4C72B0", "#8DA0CB", "#E78AC3", "#C44E52", "#FFB55A", "#DD8452"]
    for i, (name, row) in enumerate(df.iterrows()):
        ax.bar(x + i * w - 0.4 + w / 2, row[cols] * 100, w, label=name,
               color=palette[i % len(palette)])
    ax.set_xticks(x, cols)
    ax.set_ylabel("Attacks detected (%)")
    ax.set_ylim(0, 105)
    ax.set_title("Poisoning: autoencoder trained on 'normal' data that secretly contains attacks")
    ax.legend(fontsize=8, ncol=3, loc="upper right")
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / "poisoning.png", dpi=150)
    plt.close(fig)
    print(f"\nSaved {C.RESULTS_DIR / 'poisoning.json'} and reports/figures/poisoning.png")


if __name__ == "__main__":
    main()
