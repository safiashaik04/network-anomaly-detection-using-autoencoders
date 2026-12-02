"""Attack-type classifier: XGBoost (falls back to scikit-learn's gradient boosting
if xgboost isn't installed). Wraps label encoding and the "Unknown" rule."""
import numpy as np
from sklearn.preprocessing import LabelEncoder

from src import config as C

UNKNOWN = "Unknown"


class AttackClassifier:
    def __init__(self, params: dict | None = None):
        params = params or C.CLF_PARAMS
        try:
            from xgboost import XGBClassifier
            self.model = XGBClassifier(**params, tree_method="hist", n_jobs=-1,
                                       random_state=C.SEED, eval_metric="mlogloss")
            self.backend = "xgboost"
        except Exception as e:  # not installed, or its system library (libomp) is missing
            print(f"  XGBoost unavailable ({type(e).__name__}); using scikit-learn's "
                  "HistGradientBoostingClassifier instead.")
            from sklearn.ensemble import HistGradientBoostingClassifier
            self.model = HistGradientBoostingClassifier(
                max_iter=params["n_estimators"], max_depth=params["max_depth"],
                learning_rate=params["learning_rate"], random_state=C.SEED)
            self.backend = "sklearn-hgb"
        self.encoder = LabelEncoder()

    @property
    def classes_(self) -> np.ndarray:
        return self.encoder.classes_

    def fit(self, X: np.ndarray, y: np.ndarray) -> "AttackClassifier":
        self.model.fit(X, self.encoder.fit_transform(y))
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(X)

    def predict(self, X: np.ndarray, confidence: float = C.CLF_CONFIDENCE):
        """Returns (labels, top probability). Labels below `confidence` become 'Unknown'."""
        proba = self.predict_proba(X)
        top = proba.max(axis=1)
        labels = self.classes_[proba.argmax(axis=1)].astype(object)
        labels[top < confidence] = UNKNOWN
        return labels, top

    def feature_importance(self, feats: list[str]) -> dict:
        imp = getattr(self.model, "feature_importances_", None)
        if imp is None:
            return {}
        return dict(sorted(zip(feats, map(float, imp)), key=lambda kv: -kv[1]))
