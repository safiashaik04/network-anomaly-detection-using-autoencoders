"""The live detection engine used by the replay script and the dashboard.

  build_scenario()  -> an ordered "traffic stream" of test rows (normal + attack phases)
  LiveDetector      -> runs the trained autoencoder + classifier on each batch,
                       applies the alert tiers and builds explainable alerts

The models run for real on every batch (nothing is pre-computed), so the
dashboard demonstrates the actual pipeline.
"""
import json
from dataclasses import dataclass

import joblib
import numpy as np
import pandas as pd

from src import config as C
from src import detection as D
from src.models.autoencoder import feature_errors, load_model


# ---------------------------------------------------------------- scenario
def build_scenario(seed: int = C.SEED) -> pd.DataFrame:
    """Ordered stream of test rows following C.SCENARIO. Columns: features +
    label + category + phase + phase_label + window (0..n-1)."""
    rng = np.random.default_rng(seed)
    test = D.load_split("test")
    benign = test[test["category"] == "Benign"]
    used_benign = set()
    parts = []
    for step in C.SCENARIO:
        n = step["windows"]
        n_att = int(round(n * step["share"])) if step["label"] else 0
        free = benign.index.difference(list(used_benign))
        b_idx = rng.choice(free, n - n_att, replace=False)
        used_benign.update(b_idx)
        chunk = [benign.loc[b_idx]]
        if n_att:
            pool = test[test[C.LABEL_COL] == step["label"]]
            a_idx = rng.choice(pool.index, n_att, replace=len(pool) < n_att)
            chunk.append(pool.loc[a_idx])
        block = pd.concat(chunk)
        block = block.iloc[rng.permutation(len(block))].copy()
        block["phase"] = step["phase"]
        block["phase_label"] = step["label"] or "Normal"
        parts.append(block)
    stream = pd.concat(parts, ignore_index=True)
    stream["window"] = np.arange(len(stream))
    return stream


# ----------------------------------------------------------------- engine
@dataclass
class Thresholds:
    review: float      # autoencoder, 99th pct of normal
    high: float        # autoencoder, 99.9th pct of normal
    clf_high: float    # classifier confidence for a High alert


def _ae_threshold_at(pct: float) -> float:
    res = json.loads((C.RESULTS_DIR / "autoencoder.json").read_text())
    for s in res["threshold_sweep"]:
        if abs(s["percentile"] - pct) < 1e-9:
            return float(s["threshold"])
    raise ValueError(f"No autoencoder threshold stored for percentile {pct}")


class LiveDetector:
    def __init__(self):
        self.features = D.features()
        self.ae = load_model(C.MODELS_DIR / "autoencoder.pt")
        self.clf = joblib.load(C.MODELS_DIR / "classifier.joblib")
        baseline = json.loads((C.MODELS_DIR / "ae_feature_error_baseline.json").read_text())
        self.baseline = np.array([baseline[f] for f in self.features], dtype=np.float64)
        self.th = Thresholds(review=_ae_threshold_at(C.REVIEW_AE_PERCENTILE),
                             high=_ae_threshold_at(C.HIGH_AE_PERCENTILE),
                             clf_high=C.HIGH_CLF_CONFIDENCE)

    def score(self, batch: pd.DataFrame) -> pd.DataFrame:
        """Run both models on a batch and decide alert tiers.
        Returns one row per window with scores, prediction, tiers and top features."""
        X = batch[self.features].to_numpy(dtype=np.float32)
        err = feature_errors(self.ae, X)                       # (n, n_features)
        ae_score = err.mean(axis=1)
        proba = self.clf.predict_proba(X)
        conf = proba.max(axis=1)
        pred = self.clf.classes_[proba.argmax(axis=1)].astype(object)
        pred_named = pred.copy()
        pred_named[conf < C.CLF_CONFIDENCE] = "Unknown"

        ae_high = ae_score > self.th.high
        ae_review = ae_score > self.th.review
        clf_high = (pred != "Benign") & (conf >= self.th.clf_high)

        # Hybrid (recommended): autoencoder OR confident classifier
        tier_h = np.where(ae_high | clf_high, "High", np.where(ae_review, "Review", ""))
        # Autoencoder only (for comparison in the dashboard)
        tier_a = np.where(ae_high, "High", np.where(ae_review, "Review", ""))
        source = np.select([ae_review & clf_high, clf_high, ae_review],
                           ["Autoencoder + classifier", "Classifier", "Autoencoder"], "")

        # Alert type: the classifier's name; if it says Benign but the autoencoder
        # flagged it, we don't know what it is -> Unknown
        alert_type = pred_named.copy()
        alert_type[(alert_type == "Benign") & ae_review] = "Unknown"

        # Explanation: features whose reconstruction error is furthest above normal
        ratio = err / np.maximum(self.baseline, 1e-9)
        top_idx = np.argsort(-ratio, axis=1)[:, :3]
        top = [[(self.features[j], float(ratio[i, j])) for j in row] for i, row in enumerate(top_idx)]

        out = pd.DataFrame({
            "window": batch["window"].to_numpy(),
            "phase": batch["phase"].to_numpy(),
            "true_label": batch[C.LABEL_COL].to_numpy(),
            "true_category": batch["category"].to_numpy(),
            "ae_score": ae_score,
            "pred_category": pred_named,
            "confidence": conf,
            "alert_type": alert_type,
            "tier_hybrid": tier_h,
            "tier_ae_only": tier_a,
            "detected_by": source,
        })
        out["top_features"] = top
        return out


def severity(alert_type: str, tier: str) -> str:
    base = C.SEVERITY.get(alert_type, "Medium")
    if tier == "Review":
        i = max(0, C.SEVERITY_ORDER.index(base) - 1)
        return C.SEVERITY_ORDER[i]
    return base


def make_alert(row: pd.Series, tier: str, alert_id: int, th: Thresholds) -> dict:
    """Structured, explainable alert. This dict is also what the AI alert analyst receives."""
    t = row["alert_type"]
    mitre = C.ATTACK_MITRE.get(t)
    return {
        "alert_id": alert_id,
        "window": int(row["window"]),
        "tier": tier,
        "severity": severity(t, tier),
        "attack_type": t,
        "mitre_technique": f"{mitre[0]} {mitre[1]}" if mitre else "n/a",
        "classifier_confidence": round(float(row["confidence"]), 3),
        "detected_by": row["detected_by"],
        "anomaly_score": round(float(row["ae_score"]), 4),
        "score_vs_threshold": round(float(row["ae_score"]) / th.review, 2),
        "top_abnormal_features": [
            {"feature": f, "times_normal_error": round(r, 1)} for f, r in row["top_features"]],
        "suggested_remediation": C.REMEDIATION.get(t, C.REMEDIATION["Unknown"]),
        # Ground truth: only known because this is a replayed, labelled dataset
        "ground_truth": row["true_label"],
        "is_true_attack": bool(row["true_category"] != "Benign"),
    }
