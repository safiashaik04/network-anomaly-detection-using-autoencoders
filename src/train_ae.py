"""Train the autoencoder on normal traffic, set the threshold, evaluate.

Run:
  python -m src.train_ae --quick     # 1-minute smoke test (small sample, 3 epochs)
  python -m src.train_ae             # full run (about 5 minutes, CPU)
"""
import argparse
import json
import time

import numpy as np
import pandas as pd

from src import config as C
from src import detection as D
from src.data_loader import save_df
from src.models.autoencoder import feature_errors, save_model, train_autoencoder


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="small, fast smoke test")
    ap.add_argument("--device", default=None, help="cpu (default) | cuda | mps")
    args = ap.parse_args()

    feats = D.features()
    X_tr, _ = D.xy(D.load_split("benign_train"), feats)
    X_va, _ = D.xy(D.load_split("benign_val"), feats)
    test_df = D.load_split("test")
    X_te, cat_te = D.xy(test_df, feats)

    epochs = C.AE_EPOCHS
    if args.quick:
        rng = np.random.default_rng(C.SEED)
        X_tr = X_tr[rng.choice(len(X_tr), min(C.QUICK_TRAIN_ROWS, len(X_tr)), replace=False)]
        epochs = C.QUICK_EPOCHS
        print("QUICK MODE: results are only a smoke test.")
    print(f"Train {len(X_tr):,} normal rows | val {len(X_va):,} | test {len(X_te):,} | "
          f"{len(feats)} features")

    t0 = time.time()
    model, history = train_autoencoder(X_tr, X_va, epochs=epochs, device=args.device)
    train_seconds = time.time() - t0

    C.MODELS_DIR.mkdir(parents=True, exist_ok=True)
    save_model(model, C.MODELS_DIR / "autoencoder.pt")
    history["train_seconds"] = train_seconds
    (C.MODELS_DIR / "autoencoder_history.json").write_text(json.dumps(history, indent=2))
    D.plot_loss_curve(history)

    # Scores: mean squared reconstruction error per row
    val_err = feature_errors(model, X_va)
    test_err = feature_errors(model, X_te)
    val_scores, test_scores = val_err.mean(axis=1), test_err.mean(axis=1)

    threshold = D.pick_threshold(val_scores)
    D.update_thresholds("autoencoder", threshold)

    # Per-feature errors on the test set: used to explain alerts in the dashboard
    fe = test_err.astype(np.float32)
    save_df(pd.DataFrame(fe, columns=feats), C.PROCESSED_DIR / "ae_feature_errors_test")
    # Average per-feature error on normal validation data: the "normal" yardstick
    (C.MODELS_DIR / "ae_feature_error_baseline.json").write_text(
        json.dumps(dict(zip(feats, val_err.mean(axis=0).astype(float).tolist())), indent=2))

    D.save_test_scores("autoencoder", test_scores, test_df)
    D.plot_score_hist("autoencoder", test_scores, cat_te, threshold)
    res = D.evaluate("autoencoder", val_scores, test_scores, cat_te, threshold,
                     extra={"training": {k: history[k] for k in
                                         ("epochs_run", "best_val_loss", "device", "train_seconds")},
                            "quick_mode": bool(args.quick)})
    D.print_result(res)
    D.write_summary()


if __name__ == "__main__":
    main()
