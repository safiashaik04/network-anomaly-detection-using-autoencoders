"""Three simpler anomaly detectors to compare the autoencoder against.

All three learn from NORMAL traffic only and use the same threshold rule.
  - PCA reconstruction: a straight-line (linear) autoencoder
  - Isolation Forest:   isolates unusual points with random splits
  - One-Class SVM:      draws a boundary around normal data (trained on a sample)

Run:
  python -m src.baselines                  # all three (about 3-6 minutes)
  python -m src.baselines --only pca iforest
"""
import argparse
import time

import joblib
import numpy as np
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM

from src import config as C
from src import detection as D


class PCADetector:
    """Anomaly score = how badly PCA (with few components) rebuilds a row."""

    def __init__(self, n_components: int):
        self.pca = PCA(n_components=n_components, random_state=C.SEED)

    def fit(self, X):
        self.pca.fit(X)
        return self

    def score(self, X):
        rec = self.pca.inverse_transform(self.pca.transform(X))
        return np.mean((X - rec) ** 2, axis=1)


def build(key: str):
    if key == "pca":
        return PCADetector(C.PCA_COMPONENTS)
    if key == "iforest":
        return IsolationForest(n_estimators=C.IFOREST_TREES, random_state=C.SEED, n_jobs=-1)
    if key == "ocsvm":
        return OneClassSVM(kernel="rbf", gamma="scale", nu=C.OCSVM_NU)
    raise ValueError(key)


def anomaly_score(key: str, model, X: np.ndarray) -> np.ndarray:
    if key == "pca":
        return model.score(X)
    # sklearn: higher score_samples = more normal, so flip the sign
    return -model.score_samples(X)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="+", choices=["pca", "iforest", "ocsvm"],
                    default=["pca", "iforest", "ocsvm"])
    args = ap.parse_args()

    feats = D.features()
    X_tr, _ = D.xy(D.load_split("benign_train"), feats)
    X_va, _ = D.xy(D.load_split("benign_val"), feats)
    test_df = D.load_split("test")
    X_te, cat_te = D.xy(test_df, feats)
    rng = np.random.default_rng(C.SEED)

    for key in args.only:
        print(f"\nTraining {D.MODEL_NAMES[key]} ...")
        X_fit = X_tr
        if key == "ocsvm" and len(X_tr) > C.OCSVM_TRAIN_ROWS:
            X_fit = X_tr[rng.choice(len(X_tr), C.OCSVM_TRAIN_ROWS, replace=False)]
            print(f"  (One-Class SVM trained on a {len(X_fit):,}-row sample)")
        t0 = time.time()
        model = build(key).fit(X_fit)
        fit_s = time.time() - t0
        t0 = time.time()
        val_scores = anomaly_score(key, model, X_va)
        test_scores = anomaly_score(key, model, X_te)
        score_s = time.time() - t0
        print(f"  fit {fit_s:.1f}s, scoring {score_s:.1f}s")

        joblib.dump(model, C.MODELS_DIR / f"{key}.joblib")
        threshold = D.pick_threshold(val_scores)
        D.update_thresholds(key, threshold)
        D.save_test_scores(key, test_scores, test_df)
        D.plot_score_hist(key, test_scores, cat_te, threshold)
        res = D.evaluate(key, val_scores, test_scores, cat_te, threshold,
                         extra={"fit_seconds": fit_s, "score_seconds": score_s,
                                "train_rows": int(len(X_fit))})
        D.print_result(res)

    D.write_summary()


if __name__ == "__main__":
    main()
