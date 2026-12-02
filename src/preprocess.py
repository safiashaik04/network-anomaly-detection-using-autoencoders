"""Preprocessing: clean, split, scale, save.

Run:  python -m src.preprocess

Outputs in data/processed/:
  benign_train   normal traffic only -> autoencoder training
  benign_val     normal traffic only -> choosing the anomaly threshold
  attack_train   attacks only        -> attack-type classifier training
  test           held-out benign + held-out attacks -> final evaluation
Each file has the scaled feature columns plus `label` and `category`.
Also saves models/scaler.joblib and models/features.json.
"""
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from src import config as C
from src.data_loader import feature_columns, load_raw, save_df


def signed_log1p(x: np.ndarray) -> np.ndarray:
    """Compress heavy-tailed traffic counts while keeping the sign."""
    return np.sign(x) * np.log1p(np.abs(x))


def clean(df: pd.DataFrame) -> pd.DataFrame:
    before = len(df)
    feats = feature_columns(df)
    df[feats] = df[feats].replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=feats)
    df = df.drop_duplicates()
    df = df[df["category"] != "Other"]
    print(f"Cleaning: {before:,} -> {len(df):,} rows "
          f"(removed NaN/inf, duplicates, unmapped labels)")
    return df.reset_index(drop=True)


def cap_per_label(df: pd.DataFrame, cap: int, seed: int) -> pd.DataFrame:
    shuffled = df.sample(frac=1.0, random_state=seed)
    return shuffled.groupby(C.LABEL_COL).head(cap)


def main() -> None:
    df = clean(load_raw())

    # Drop columns chosen after the EDA shortcut review
    drop = [c for c in C.DROP_COLUMNS if c in df.columns]
    if drop:
        df = df.drop(columns=drop)
        print(f"Dropped columns from config.DROP_COLUMNS: {drop}")

    benign = df[df["category"] == "Benign"].sample(frac=1.0, random_state=C.SEED)
    attacks = df[df["category"] != "Benign"]

    # Benign: train / val / test
    n = len(benign)
    n_tr = int(n * C.BENIGN_TRAIN_FRAC)
    n_va = int(n * C.BENIGN_VAL_FRAC)
    b_train, b_val, b_test = benign[:n_tr], benign[n_tr:n_tr + n_va], benign[n_tr + n_va:]

    # Remove features that never change in normal training traffic
    feats = feature_columns(df)
    constant = [c for c in feats if b_train[c].nunique() <= 1]
    if constant:
        print(f"Dropping columns constant in benign training data: {constant}")
        feats = [c for c in feats if c not in constant]

    # Attacks: cap each fine label, then split classifier-train vs test
    attacks = cap_per_label(attacks, C.ATTACK_CAP_PER_LABEL, C.SEED)
    a_train, a_test = train_test_split(
        attacks, train_size=C.ATTACK_CLF_TRAIN_FRAC,
        stratify=attacks[C.LABEL_COL], random_state=C.SEED)

    test = pd.concat([b_test, a_test]).sample(frac=1.0, random_state=C.SEED)

    # Scale: log-compress, then standardise using BENIGN TRAIN statistics only
    scaler = StandardScaler().fit(signed_log1p(b_train[feats].to_numpy()))

    def transform(part: pd.DataFrame) -> pd.DataFrame:
        X = scaler.transform(signed_log1p(part[feats].to_numpy())).astype("float32")
        out = pd.DataFrame(X, columns=feats, index=part.index)
        out[C.LABEL_COL] = part[C.LABEL_COL].values
        out["category"] = part["category"].values
        return out.reset_index(drop=True)

    C.MODELS_DIR.mkdir(parents=True, exist_ok=True)
    for name, part in (("benign_train", b_train), ("benign_val", b_val),
                       ("attack_train", a_train), ("test", test)):
        path = save_df(transform(part), C.PROCESSED_DIR / name)
        print(f"Saved {name:<13} {len(part):>9,} rows -> {path.name}")

    joblib.dump(scaler, C.MODELS_DIR / "scaler.joblib")
    (C.MODELS_DIR / "features.json").write_text(json.dumps(feats, indent=2))

    print("\nTest set composition:")
    print(test["category"].value_counts().to_string())
    print(f"\nFeatures used: {len(feats)}. Scaler + feature list saved in {C.MODELS_DIR}")


if __name__ == "__main__":
    main()
