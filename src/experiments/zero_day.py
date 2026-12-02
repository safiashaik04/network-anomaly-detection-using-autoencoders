"""Zero-day test.

For each attack category: retrain the classifier WITHOUT that category, then
show it the held-out attacks. The autoencoder never used labels, so its
detection is unchanged. The question is what the classifier says about an
attack type it has never seen: "Unknown" (good), a wrong type (misleading),
or "Benign" (dangerous: the alert would be dismissed).

Run:  python -m src.experiments.zero_day     (about 3-8 minutes, 7 retrains)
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
from src.data_loader import load_df
from src.models.classifier import UNKNOWN, AttackClassifier
from src.train_classifier import training_data


def main() -> None:
    feats = D.features()
    test = D.load_split("test")
    X_te, cat_te = D.xy(test, feats)
    thr = json.loads((C.MODELS_DIR / "thresholds.json").read_text())["autoencoder"]["threshold"]
    flagged = load_df(C.PROCESSED_DIR / "scores_test")["score_autoencoder"].to_numpy() > thr

    rows = []
    for held in D.CATEGORY_ORDER:
        t0 = time.time()
        X, y = training_data(feats, exclude=held)
        clf = AttackClassifier(C.ZERO_DAY_PARAMS).fit(X, y)
        m = cat_te == held
        pred, conf = clf.predict(X_te[m])
        fl = flagged[m]
        n = int(m.sum())
        # Known categories for comparison: how confident is the classifier normally?
        known = (cat_te != held) & (cat_te != "Benign")
        _, conf_known = clf.predict(X_te[known])
        wrong = pred[fl & (pred != UNKNOWN) & (pred != "Benign")]
        row = {
            "held_out": held,
            "test_rows": n,
            "ae_detected": float(fl.mean()),
            "flagged_unknown": float(np.mean(fl & (pred == UNKNOWN))),
            "flagged_wrong_type": float(np.mean(fl & (pred != UNKNOWN) & (pred != "Benign"))),
            "flagged_dismissed_benign": float(np.mean(fl & (pred == "Benign"))),
            "most_common_wrong_label": (pd.Series(wrong).mode().iat[0] if len(wrong) else "-"),
            "median_confidence_unseen": float(np.median(conf)),
            "median_confidence_known": float(np.median(conf_known)),
        }
        rows.append(row)
        print(f"{held:<11} AE caught {row['ae_detected']:6.1%} | of all rows: "
              f"Unknown {row['flagged_unknown']:6.1%}, wrong type {row['flagged_wrong_type']:6.1%} "
              f"(mostly {row['most_common_wrong_label']}), dismissed {row['flagged_dismissed_benign']:6.1%} "
              f"| confidence unseen {row['median_confidence_unseen']:.2f} vs known "
              f"{row['median_confidence_known']:.2f}  ({time.time() - t0:.0f}s)")

    C.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (C.RESULTS_DIR / "zero_day.json").write_text(json.dumps(
        {"confidence_threshold": C.CLF_CONFIDENCE, "rows": rows}, indent=2))

    df = pd.DataFrame(rows).set_index("held_out")
    parts = {"Flagged → Unknown (good)": df["flagged_unknown"],
             "Flagged → wrong type": df["flagged_wrong_type"],
             "Flagged → dismissed as Benign": df["flagged_dismissed_benign"],
             "Not flagged by autoencoder": 1 - df["ae_detected"]}
    colors = ["#55A868", "#DD8452", "#CCB974", "#C44E52"]
    fig, ax = plt.subplots(figsize=(10, 4.5))
    left = np.zeros(len(df))
    for (lab, v), colr in zip(parts.items(), colors):
        ax.barh(df.index, v * 100, left=left, color=colr, label=lab)
        left += v.to_numpy() * 100
    ax.invert_yaxis()
    ax.set_xlim(0, 100)
    ax.set_xlabel("% of the held-out attack's test rows")
    ax.set_title("Zero-day test: attack type never seen by the classifier")
    ax.legend(fontsize=8, loc="lower center", bbox_to_anchor=(0.5, -0.38), ncol=2)
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / "zero_day.png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    print(f"\nSaved {C.RESULTS_DIR / 'zero_day.json'} and reports/figures/zero_day.png")


if __name__ == "__main__":
    main()
