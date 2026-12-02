"""Attack-type classifier + the full two-stage pipeline.

Stage 1 (autoencoder) flags suspicious traffic; stage 2 (this classifier) names it:
DDoS, DoS, Mirai, Recon, Spoofing, Web, BruteForce, Benign (= false alarm), or
Unknown (classifier not confident enough).

Run:  python -m src.train_classifier      (about 1-3 minutes)
Needs: train_ae.py run first (models/thresholds.json and data/processed/scores_test).
"""
import json
import time

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix

from src import config as C
from src import detection as D
from src.data_loader import load_df, save_df
from src.models.classifier import UNKNOWN, AttackClassifier

CLASSES = ["Benign"] + D.CATEGORY_ORDER


def training_data(feats, exclude: str | None = None):
    """Attack rows (optionally without one category) + a sample of normal rows."""
    att = D.load_split("attack_train")
    if exclude:
        att = att[att["category"] != exclude]
    ben = D.load_split("benign_train").sample(
        n=C.CLF_BENIGN_ROWS, random_state=C.SEED)
    df = pd.concat([att, ben], ignore_index=True)
    return D.xy(df, feats)


def pipeline_outcome(flagged: np.ndarray, pred: np.ndarray, true_cat: np.ndarray) -> np.ndarray:
    """What happened to each test row after both stages."""
    out = np.full(len(true_cat), "Missed", dtype=object)
    is_att = true_cat != "Benign"
    out[~is_att & ~flagged] = "Correctly ignored"
    out[~is_att & flagged & (pred == "Benign")] = "False alarm dismissed"
    out[~is_att & flagged & (pred != "Benign")] = "False alarm raised"
    out[is_att & flagged & (pred == true_cat)] = "Caught + correctly named"
    out[is_att & flagged & (pred == UNKNOWN)] = "Caught as Unknown"
    out[is_att & flagged & (pred == "Benign")] = "Caught, then dismissed"
    wrong = is_att & flagged & (pred != true_cat) & (pred != UNKNOWN) & (pred != "Benign")
    out[wrong] = "Caught, wrong type"
    return out


def plot_confusion(cm: np.ndarray, labels: list[str], path, title: str) -> None:
    norm = cm / cm.sum(axis=1, keepdims=True).clip(min=1)
    fig, ax = plt.subplots(figsize=(8, 6.5))
    im = ax.imshow(norm * 100, cmap="Blues", vmin=0, vmax=100)
    ax.set_xticks(range(len(labels)), labels, rotation=45, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    for i in range(norm.shape[0]):
        for j in range(norm.shape[1]):
            if norm[i, j] >= 0.005:
                ax.text(j, i, f"{norm[i, j] * 100:.0f}", ha="center", va="center",
                        fontsize=8, color="white" if norm[i, j] > 0.5 else "black")
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    ax.set_title(title)
    fig.colorbar(im, ax=ax, label="% of true class")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_pipeline(table: pd.DataFrame, path) -> None:
    order = ["Caught + correctly named", "Caught, wrong type", "Caught as Unknown",
             "Caught, then dismissed", "Missed"]
    colors = ["#55A868", "#DD8452", "#8172B3", "#CCB974", "#C44E52"]
    t = table.reindex(columns=order, fill_value=0) * 100
    fig, ax = plt.subplots(figsize=(10, 4.5))
    left = np.zeros(len(t))
    for col, colr in zip(order, colors):
        ax.barh(t.index, t[col], left=left, color=colr, label=col)
        left += t[col].to_numpy()
    ax.invert_yaxis()
    ax.set_xlabel("% of attack rows in test set")
    ax.set_xlim(0, 100)
    ax.set_title("Full pipeline: what happens to each attack type")
    ax.legend(fontsize=8, loc="lower center", bbox_to_anchor=(0.5, -0.38), ncol=3)
    fig.tight_layout()
    fig.savefig(path, dpi=150, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    feats = D.features()
    X, y = training_data(feats)
    print(f"Training classifier on {len(X):,} rows "
          f"({(y != 'Benign').sum():,} attack + {(y == 'Benign').sum():,} normal)")
    t0 = time.time()
    clf = AttackClassifier().fit(X, y)
    fit_s = time.time() - t0
    print(f"  backend: {clf.backend}, fit {fit_s:.1f}s")
    joblib.dump(clf, C.MODELS_DIR / "classifier.joblib")

    test = D.load_split("test")
    X_te, cat_te = D.xy(test, feats)
    t0 = time.time()
    pred, conf = clf.predict(X_te)
    pred_s = time.time() - t0

    # ---- (a) Classifier alone, on every test row
    raw = clf.classes_[clf.predict_proba(X_te).argmax(axis=1)]
    cm = confusion_matrix(cat_te, raw, labels=CLASSES)
    rep = classification_report(cat_te, raw, labels=CLASSES, output_dict=True, zero_division=0)
    plot_confusion(cm, CLASSES, C.FIGURES_DIR / "classifier_confusion.png",
                   "Attack-type classifier alone (row %, test set)")
    print("\n=== Classifier alone (no autoencoder) ===")
    print(f"Accuracy {rep['accuracy']:.3f} | macro F1 {rep['macro avg']['f1-score']:.3f}")
    for c in CLASSES:
        r = rep[c]
        print(f"  {c:<11} precision {r['precision']:.3f}  recall {r['recall']:.3f}  "
              f"F1 {r['f1-score']:.3f}")

    # ---- (b) Full pipeline: autoencoder flags, classifier names
    thr = json.loads((C.MODELS_DIR / "thresholds.json").read_text())["autoencoder"]["threshold"]
    scores = load_df(C.PROCESSED_DIR / "scores_test")
    flagged = scores["score_autoencoder"].to_numpy() > thr
    outcome = pipeline_outcome(flagged, pred, cat_te)
    att = cat_te != "Benign"
    per_cat = (pd.crosstab(pd.Series(cat_te[att], name="category"),
                           pd.Series(outcome[att], name="outcome"), normalize="index")
               .reindex(D.CATEGORY_ORDER))
    plot_pipeline(per_cat, C.FIGURES_DIR / "pipeline_outcomes.png")
    overall = pd.Series(outcome[att]).value_counts(normalize=True).to_dict()
    ben = pd.Series(outcome[~att]).value_counts().to_dict()
    print("\n=== Full pipeline (autoencoder flags -> classifier names) ===")
    for k, v in sorted(overall.items(), key=lambda kv: -kv[1]):
        print(f"  {k:<26} {v:6.1%} of attacks")
    print(f"  Normal rows: {ben}")
    print("\nPer attack type (share of that type's test rows):")
    print((per_cat * 100).round(1).fillna(0).to_string())

    # ---- (c) Hybrid: alert if the autoencoder flags OR the classifier is confident
    #          it's a known attack. The classifier knows quiet attacks (e.g. Spoofing)
    #          that the autoencoder can't see; the autoencoder covers unknown attacks.
    proba_top = conf
    raw_te = clf.classes_[clf.predict_proba(X_te).argmax(axis=1)]
    hybrid = []
    print("\n=== Hybrid alerting: autoencoder flag OR confident classifier ===")
    for cut in (0.6, 0.9, 0.99):
        alert = flagged | ((raw_te != "Benign") & (proba_top >= cut))
        h = {"classifier_confidence": cut,
             "detection_rate": float(alert[att].mean()),
             "false_alarm_rate": float(alert[~att].mean()),
             "per_category_detection": {c: float(alert[cat_te == c].mean()) for c in D.CATEGORY_ORDER}}
        hybrid.append(h)
        print(f"  confidence >= {cut:<4}: detection {h['detection_rate']:6.1%} | false alarms "
              f"{h['false_alarm_rate']:6.2%} | Spoofing {h['per_category_detection']['Spoofing']:6.1%} "
              f"| Web {h['per_category_detection']['Web']:6.1%}")
    print(f"  (autoencoder alone: detection {flagged[att].mean():.1%}, "
          f"false alarms {flagged[~att].mean():.2%})")

    # Save predictions for the dashboard
    scores["pred_category"] = pred
    scores["pred_confidence"] = conf.astype(np.float32)
    scores["ae_flagged"] = flagged
    save_df(scores, C.PROCESSED_DIR / "scores_test")

    res = {
        "backend": clf.backend, "fit_seconds": fit_s, "predict_seconds": pred_s,
        "train_rows": int(len(X)), "confidence_threshold": C.CLF_CONFIDENCE,
        "classifier_alone": {"accuracy": rep["accuracy"],
                             "macro_f1": rep["macro avg"]["f1-score"],
                             "per_class": {c: {k: rep[c][k] for k in ("precision", "recall", "f1-score", "support")}
                                           for c in CLASSES},
                             "confusion_matrix": cm.tolist(), "labels": CLASSES},
        "pipeline": {"attack_outcomes": overall,
                     "normal_outcomes": {k: int(v) for k, v in ben.items()},
                     "per_category": per_cat.fillna(0).to_dict(orient="index")},
        "hybrid": hybrid,
        "autoencoder_alone": {"detection_rate": float(flagged[att].mean()),
                              "false_alarm_rate": float(flagged[~att].mean())},
        "feature_importance_top10": dict(list(clf.feature_importance(feats).items())[:10]),
    }
    C.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (C.RESULTS_DIR / "classifier.json").write_text(json.dumps(res, indent=2))
    print(f"\nSaved models/classifier.joblib and {C.RESULTS_DIR / 'classifier.json'}")


if __name__ == "__main__":
    main()
