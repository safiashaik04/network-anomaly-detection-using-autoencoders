"""Full evaluation + one summary report.

  - ROC and precision-recall curves for all four detectors
  - Detection rate for each of the 33 attack types (which floods slip through?)
  - Alert volume: false alerts per day at different thresholds and network sizes
  - reports/evaluation_results.md combining the classifier, zero-day and poisoning results

Run last:  python -m src.evaluate     (under a minute)
"""
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_curve, roc_curve

from src import config as C
from src import detection as D
from src.data_loader import load_df

COLORS = {"autoencoder": "#4C72B0", "pca": "#DD8452", "iforest": "#55A868", "ocsvm": "#C44E52"}


def _json(name):
    p = C.RESULTS_DIR / f"{name}.json"
    return json.loads(p.read_text()) if p.exists() else None


def curves(scores: pd.DataFrame, models: list[str]) -> None:
    y = (scores["category"] != "Benign").to_numpy()
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(12, 4.8))
    for m in models:
        s = scores[f"score_{m}"].to_numpy()
        r = _json(m)
        fpr, tpr, _ = roc_curve(y, s)
        a1.plot(fpr * 100, tpr * 100, color=COLORS[m],
                label=f"{D.MODEL_NAMES[m]} (AUC {r['roc_auc']:.3f})")
        p, rc, _ = precision_recall_curve(y, s)
        a2.plot(rc * 100, p * 100, color=COLORS[m],
                label=f"{D.MODEL_NAMES[m]} (AP {r['pr_auc']:.3f})")
    a1.set_xscale("log")
    a1.set_xlim(0.01, 100)
    a1.axvline(1, color="grey", ls=":", lw=1)
    a1.text(1.1, 92, "1% false alarms", color="grey", fontsize=8)
    a1.set_xlabel("False alarm rate (%, log scale)")
    a1.set_ylabel("Attacks detected (%)")
    a1.set_title("ROC curve")
    a1.legend(fontsize=8, loc="lower right")
    a2.set_xlabel("Attacks detected (recall, %)")
    a2.set_ylabel("Alerts that are real attacks (precision, %)")
    a2.set_title("Precision-recall curve")
    a2.legend(fontsize=8, loc="lower left")
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / "roc_pr_curves.png", dpi=150)
    plt.close(fig)


def per_label(scores: pd.DataFrame, models: list[str], thresholds: dict) -> pd.DataFrame:
    att = scores[scores["category"] != "Benign"]
    out = {}
    for m in models:
        out[D.MODEL_NAMES[m]] = (att[f"score_{m}"] > thresholds[m]["threshold"]).groupby(
            att[C.LABEL_COL]).mean()
    df = pd.DataFrame(out)
    df.insert(0, "Category", att.groupby(C.LABEL_COL)["category"].first())
    df.insert(1, "Test rows", att.groupby(C.LABEL_COL).size())
    return df.sort_values(D.MODEL_NAMES["autoencoder"])


def alert_volume(ae: dict) -> pd.DataFrame:
    rows = []
    for s in ae["threshold_sweep"]:
        row = {"Threshold (pct of normal)": s["percentile"],
               "False alarm rate": s["false_alarm_rate"],
               "Attacks detected": s["detection_rate"]}
        for name, n in C.TRAFFIC_SCENARIOS.items():
            row[f"False alerts/day: {name}"] = s["false_alarm_rate"] * n
        rows.append(row)
    return pd.DataFrame(rows)


def plot_alert_volume(av: pd.DataFrame) -> None:
    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax2 = ax.twinx()
    x = np.arange(len(av))
    for i, name in enumerate(C.TRAFFIC_SCENARIOS):
        ax.bar(x + (i - 1) * 0.25, av[f"False alerts/day: {name}"], 0.25,
               label=f"False alerts/day: {name}", color=["#8DA0CB", "#4C72B0", "#1F3B73"][i])
    ax.set_yscale("log")
    ax.set_ylabel("False alerts per day (log scale)")
    ax2.plot(x, av["Attacks detected"] * 100, color="#C44E52", marker="o", lw=2,
             label="Attacks detected (%)")
    ax2.set_ylabel("Attacks detected (%)", color="#C44E52")
    ax2.set_ylim(0, 100)
    ax.set_xticks(x, [f"{p:g}th" for p in av["Threshold (pct of normal)"]])
    ax.set_xlabel("Autoencoder threshold (percentile of normal validation scores)")
    ax.set_title("Alert fatigue: stricter threshold = fewer false alerts, fewer attacks caught")
    h1, l1 = ax.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, fontsize=8, loc="upper right")
    fig.tight_layout()
    fig.savefig(C.FIGURES_DIR / "alert_volume.png", dpi=150)
    plt.close(fig)


def pct(v):
    return f"{v:.1%}"


def write_report(per_lab: pd.DataFrame, av: pd.DataFrame) -> None:
    L = ["# Evaluation results", ""]

    clf = _json("classifier")
    if clf:
        ca = clf["classifier_alone"]
        L += ["## 1. Attack-type classifier", "",
              f"Backend: {clf['backend']}. Trained on {clf['train_rows']:,} rows. "
              f"Below {clf['confidence_threshold']:.0%} confidence it answers **Unknown**.", "",
              f"**Classifier alone (every test row):** accuracy {ca['accuracy']:.3f}, "
              f"macro F1 {ca['macro_f1']:.3f}", "",
              "| Class | Precision | Recall | F1 | Test rows |", "|---|---|---|---|---|"]
        for c, r in ca["per_class"].items():
            L.append(f"| {c} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1-score']:.3f} | "
                     f"{int(r['support']):,} |")
        pl = clf["pipeline"]
        L += ["", "## 2. Full pipeline (autoencoder flags → classifier names)", "",
              "| Outcome for attack rows | Share |", "|---|---|"]
        L += [f"| {k} | {pct(v)} |" for k, v in sorted(pl["attack_outcomes"].items(),
                                                       key=lambda kv: -kv[1])]
        L += ["", f"Normal rows: {pl['normal_outcomes']}", "",
              "Per attack type:", "",
              "| Type | Caught + named | Wrong type | Unknown | Dismissed | Missed |",
              "|---|---|---|---|---|---|"]
        for c, r in pl["per_category"].items():
            L.append(f"| {c} | {pct(r.get('Caught + correctly named', 0))} | "
                     f"{pct(r.get('Caught, wrong type', 0))} | {pct(r.get('Caught as Unknown', 0))} | "
                     f"{pct(r.get('Caught, then dismissed', 0))} | {pct(r.get('Missed', 0))} |")
        if clf.get("hybrid"):
            ae = clf["autoencoder_alone"]
            L += ["", "### Hybrid alerting: autoencoder flag OR confident classifier", "",
                  "| Rule | Attacks detected | False alarms | Spoofing | Web | BruteForce |",
                  "|---|---|---|---|---|---|",
                  f"| Autoencoder alone | {pct(ae['detection_rate'])} | {ae['false_alarm_rate']:.2%} | - | - | - |"]
            for h in clf["hybrid"]:
                d = h["per_category_detection"]
                L.append(f"| + classifier ≥ {h['classifier_confidence']:g} | {pct(h['detection_rate'])} | "
                         f"{h['false_alarm_rate']:.2%} | {pct(d['Spoofing'])} | {pct(d['Web'])} | "
                         f"{pct(d['BruteForce'])} |")
        if clf.get("feature_importance_top10"):
            L += ["", "Most important features for naming the attack: " +
                  ", ".join(clf["feature_importance_top10"].keys())]
        L.append("")

    zd = _json("zero_day")
    if zd:
        L += ["## 3. Zero-day test (classifier never saw this attack type)", "",
              "| Held-out type | Autoencoder caught | → Unknown | → Wrong type (most common) | "
              "→ Dismissed as Benign | Median confidence: unseen vs known |",
              "|---|---|---|---|---|---|"]
        for r in zd["rows"]:
            L.append(f"| {r['held_out']} | {pct(r['ae_detected'])} | {pct(r['flagged_unknown'])} | "
                     f"{pct(r['flagged_wrong_type'])} ({r['most_common_wrong_label']}) | "
                     f"{pct(r['flagged_dismissed_benign'])} | "
                     f"{r['median_confidence_unseen']:.2f} vs {r['median_confidence_known']:.2f} |")
        L.append("")

    po = _json("poisoning")
    if po:
        L += ["## 4. Poisoning test", "",
              "| Scenario | Attacks detected | False alarms | " +
              " | ".join(D.CATEGORY_ORDER) + " |",
              "|---|---|---|" + "---|" * len(D.CATEGORY_ORDER)]
        for r in po["results"]:
            L.append(f"| {r['scenario']} | {pct(r['detection_rate'])} | "
                     f"{r['false_alarm_rate']:.2%} | " +
                     " | ".join(pct(r["per_category_detection"][c]) for c in D.CATEGORY_ORDER) + " |")
        L.append("")

    L += ["## 5. Alert volume (autoencoder)", "",
          "Rows are short packet windows, so traffic sizes are rough assumptions: " +
          ", ".join(f"{k} ≈ {v:,} windows/day" for k, v in C.TRAFFIC_SCENARIOS.items()) + ".", "",
          "| Threshold | False alarm rate | Attacks detected | " +
          " | ".join(f"False alerts/day ({k})" for k in C.TRAFFIC_SCENARIOS) + " |",
          "|---|---|---|" + "---|" * len(C.TRAFFIC_SCENARIOS)]
    for _, r in av.iterrows():
        L.append(f"| {r['Threshold (pct of normal)']:g}th | {r['False alarm rate']:.2%} | "
                 f"{pct(r['Attacks detected'])} | " +
                 " | ".join(f"{r[f'False alerts/day: {k}']:,.0f}" for k in C.TRAFFIC_SCENARIOS) + " |")

    L += ["", "## 6. Detection per attack type (all 33)", "",
          "| Attack | Category | Test rows | " + " | ".join(per_lab.columns[2:]) + " |",
          "|---|---|---|" + "---|" * (len(per_lab.columns) - 2)]
    for lab, r in per_lab.iterrows():
        L.append(f"| {lab} | {r['Category']} | {int(r['Test rows']):,} | " +
                 " | ".join(pct(r[c]) for c in per_lab.columns[2:]) + " |")

    L += ["", "Charts: `reports/figures/`"]
    (C.REPORTS_DIR / "evaluation_results.md").write_text("\n".join(L) + "\n")


def main() -> None:
    scores = load_df(C.PROCESSED_DIR / "scores_test")
    thresholds = json.loads((C.MODELS_DIR / "thresholds.json").read_text())
    models = [m for m in D.MODEL_NAMES if f"score_{m}" in scores.columns and _json(m)]
    curves(scores, models)

    per_lab = per_label(scores, models, thresholds)
    print("Detection per attack type (autoencoder vs others), weakest first:")
    print((per_lab.iloc[:, 2:] * 100).round(1).join(per_lab["Category"]).to_string())

    av = alert_volume(_json("autoencoder"))
    plot_alert_volume(av)
    print("\nAlert volume (autoencoder):")
    show = av.copy()
    show["False alarm rate"] = (show["False alarm rate"] * 100).round(2)
    show["Attacks detected"] = (show["Attacks detected"] * 100).round(1)
    for k in C.TRAFFIC_SCENARIOS:
        show[f"False alerts/day: {k}"] = show[f"False alerts/day: {k}"].round(0).astype(int)
    print(show.to_string(index=False))

    write_report(per_lab, av)
    print(f"\nWrote {C.REPORTS_DIR / 'evaluation_results.md'} and charts in reports/figures/")


if __name__ == "__main__":
    main()
