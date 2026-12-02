"""Data exploration: what is in the data, is it clean, are there shortcut features?

Run:  python -m src.eda
Writes: reports/eda_summary.md and charts in reports/figures/
"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from src import config as C
from src.data_loader import feature_columns, load_raw


def main() -> None:
    C.FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    df = load_raw()
    feats = feature_columns(df)
    X = df[feats]
    lines = ["# EDA summary (CICIoT2023 sample)", ""]

    # 1. Size and classes
    lines += [f"- Rows loaded: **{len(df):,}** (up to {C.MAX_BENIGN_ROWS:,} benign, "
              f"up to {C.ROWS_PER_ATTACK_LABEL:,} per attack label) from `{C.raw_dir()}`",
              f"- Features: **{len(feats)}**", ""]
    cat_counts = df["category"].value_counts()
    lines += ["## Rows per category", "", "| Category | Rows |", "|---|---|"]
    lines += [f"| {k} | {v:,} |" for k, v in cat_counts.items()]
    lines += ["", "## Rows per fine-grained label", "", "| Label | Category | Rows |", "|---|---|---|"]
    lab = df.groupby([C.LABEL_COL, "category"]).size().sort_values(ascending=False)
    lines += [f"| {l} | {c} | {n:,} |" for (l, c), n in lab.items()]
    other = df.loc[df["category"] == "Other", C.LABEL_COL].unique()
    if len(other):
        lines += ["", f"**Unmapped labels (fix in config.label_to_category):** {list(other)}"]

    # 2. Data quality
    n_nan = int(X.isna().sum().sum())
    n_inf = int(np.isinf(X.to_numpy()).sum())
    n_dup = int(df.duplicated().sum())
    benign = df[df["category"] == "Benign"]
    constant_all = [c for c in feats if X[c].nunique(dropna=True) <= 1]
    constant_benign = [c for c in feats if benign[c].nunique(dropna=True) <= 1]
    lines += ["", "## Data quality", "",
              f"- Missing values: {n_nan:,}",
              f"- Infinite values: {n_inf:,}",
              f"- Duplicate rows: {n_dup:,}",
              f"- Constant columns (whole sample): {constant_all or 'none'}",
              f"- Constant columns (benign only): {constant_benign or 'none'}"]

    # 3. Shortcut / leakage check: can ONE feature alone separate benign vs attack?
    y = (df["category"] != "Benign").astype(int).to_numpy()
    aucs = {}
    for c in feats:
        v = X[c].replace([np.inf, -np.inf], np.nan).fillna(0).to_numpy()
        try:
            a = roc_auc_score(y, v)
            aucs[c] = max(a, 1 - a)
        except ValueError:
            aucs[c] = float("nan")
    auc_s = pd.Series(aucs).sort_values(ascending=False)
    flagged = auc_s[auc_s >= C.SHORTCUT_AUC_FLAG]
    lines += ["", "## Single-feature separability (shortcut check)", "",
              "A feature that alone separates benign from attack almost perfectly may be a "
              "dataset artifact (shortcut) rather than real attack behaviour. Review these "
              "before deciding `DROP_COLUMNS` in `src/config.py`.", "",
              "| Feature | AUC alone |", "|---|---|"]
    lines += [f"| {c} | {a:.3f} |" for c, a in auc_s.head(15).items()]
    lines += ["", f"Flagged (AUC >= {C.SHORTCUT_AUC_FLAG}): {list(flagged.index) or 'none'}"]

    # 3b. Same check per attack category (benign vs one category at a time)
    lines += ["", "### Per category: best single feature", "",
              "| Category | Top features (AUC alone) |", "|---|---|"]
    is_b = (df["category"] == "Benign").to_numpy()
    Xv = X.replace([np.inf, -np.inf], np.nan).fillna(0)
    for cat in sorted(c for c in df["category"].unique() if c != "Benign"):
        m = is_b | (df["category"] == cat).to_numpy()
        yc = (df["category"].to_numpy()[m] == cat).astype(int)
        res = {}
        for c in feats:
            a = roc_auc_score(yc, Xv[c].to_numpy()[m])
            res[c] = max(a, 1 - a)
        top3 = pd.Series(res).sort_values(ascending=False).head(3)
        lines.append(f"| {cat} | " + ", ".join(f"{k} {v:.3f}" for k, v in top3.items()) + " |")
    if "Number" in df.columns:
        win = df.groupby("category")["Number"].median()
        lines += ["", "### Window size (`Number`) by category (median)", "",
                  "| Category | Median `Number` |", "|---|---|"]
        lines += [f"| {k} | {v:.0f} |" for k, v in win.items()]

    # 4. Charts
    fig, ax = plt.subplots(figsize=(8, 4))
    cat_counts.sort_values().plot.barh(ax=ax, color="#4C72B0")
    ax.set_xscale("log")
    ax.set_xlabel("Rows (log scale)")
    ax.set_title("CICIoT2023 sample: rows per category")
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / "eda_category_counts.png", dpi=150)
    plt.close(fig)

    top = auc_s.head(6).index.tolist()
    fig, axes = plt.subplots(2, 3, figsize=(12, 6))
    for ax, c in zip(axes.ravel(), top):
        for name, grp, col in (("Benign", df[df["category"] == "Benign"], "#4C72B0"),
                               ("Attack", df[df["category"] != "Benign"], "#DD8452")):
            vals = np.log1p(grp[c].clip(lower=0).replace([np.inf], np.nan).dropna())
            ax.hist(vals, bins=50, alpha=0.6, density=True, label=name, color=col)
        ax.set_title(c)
    axes.ravel()[0].legend()
    fig.suptitle("Most separating features: benign vs attack (log1p scale)")
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / "eda_top_features.png", dpi=150)
    plt.close(fig)

    out = C.REPORTS_DIR / "eda_summary.md"
    out.write_text("\n".join(lines) + "\n")
    print(f"\nWrote {out}\nCharts in {C.FIGURES_DIR}")


if __name__ == "__main__":
    main()
