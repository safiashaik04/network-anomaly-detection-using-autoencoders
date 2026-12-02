"""Network Anomaly Detection: live dashboard.

Run from the project folder:
    streamlit run dashboard/app.py

Replays the demo scenario (normal traffic + attack phases from the CICIoT2023
test set) through the trained autoencoder and classifier in real time.
"""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src import config as C
from src.live import LiveDetector, build_scenario, make_alert
from src.llm_analyst import explain_alert

st.set_page_config(page_title="IoT Network Anomaly Detection", page_icon="🛡️", layout="wide")

TIER_COLORS = {"High": "#C92A2A", "Review": "#F59F00", "": "#9DB4D3"}
# "Priority" = how urgently to look at it (tier); "Severity" = how damaging the attack type is
TIER_LABEL = {"High": "Immediate", "Review": "Review"}
SEV_COLORS = {"Critical": {"bg": "#8B0000", "fg": "#FFFFFF"},   # dark red
              "High":     {"bg": "#E5484D", "fg": "#FFFFFF"},   # red
              "Medium":   {"bg": "#F59F00", "fg": "#000000"},   # orange
              "Low":      {"bg": "#FFD43B", "fg": "#000000"}}   # yellow


def style_severity(df: pd.DataFrame):
    """Colour the Severity column: Critical dark red, High red, Medium orange, Low yellow."""
    def cell(v):
        c = SEV_COLORS.get(v)
        return f"background-color: {c['bg']}; color: {c['fg']}; font-weight: 600" if c else ""
    sty = df.style
    fn = getattr(sty, "map", None) or sty.applymap
    return fn(cell, subset=["Severity"])
SHORT_PHASE = {"Reconnaissance: port scan": "Port scan", "Brute force on a login": "Brute force",
               "DDoS: SYN flood": "DDoS flood", "ARP spoofing (man-in-the-middle)": "ARP spoofing",
               "Mirai botnet flood": "Mirai botnet", "Web attack: SQL injection": "SQL injection"}
SHORT_SOURCE = {"Autoencoder + classifier": "Both", "Classifier": "Classifier",
                "Autoencoder": "Autoencoder"}


# ------------------------------------------------------------ loading
@st.cache_resource(show_spinner="Loading trained models...")
def get_detector() -> LiveDetector:
    return LiveDetector()


@st.cache_data(show_spinner="Building the traffic scenario...")
def get_stream() -> pd.DataFrame:
    return build_scenario()


def init_state() -> None:
    ss = st.session_state
    ss.setdefault("cursor", 0)
    ss.setdefault("playing", False)
    ss.setdefault("scored", [])        # list of scored batches (DataFrames)


def reset() -> None:
    st.session_state.cursor = 0
    st.session_state.playing = False
    st.session_state.scored = []


det = get_detector()
stream = get_stream()
init_state()
ss = st.session_state

# ------------------------------------------------------------ sidebar
with st.sidebar:
    st.header("Controls")
    c1, c2 = st.columns(2)
    if c1.button("⏸ Pause" if ss.playing else "▶ Start", type="primary"):
        if not ss.playing and ss.cursor >= len(stream):
            reset()                # replay finished: Start begins again from the top
        ss.playing = not ss.playing
        st.rerun()                 # redraw so the button label matches the new state
    if c2.button("⟲ Reset"):
        reset()
        st.rerun()
    speed = st.slider("Speed (traffic windows per second)", 5, 200, 40, step=5)
    if st.button("⏭ Jump to end"):
        ss.playing = False
        rest = stream.iloc[ss.cursor:]
        for i in range(0, len(rest), 200):
            ss.scored.append(det.score(rest.iloc[i:i + 200]))
        ss.cursor = len(stream)
        st.rerun()
    mode = st.radio("Alert rule", ["Hybrid (autoencoder OR confident classifier)",
                                   "Autoencoder only"],
                    help="Hybrid was the best rule in evaluation: same false-alarm rate, "
                         "about 15 points more attacks caught.")
    tier_col = "tier_hybrid" if mode.startswith("Hybrid") else "tier_ae_only"
    show_review = st.checkbox("Show 'Review' alerts in the live feed", value=False)
    st.caption(f"Thresholds: Review = autoencoder score > {det.th.review:.3f} "
               f"({C.REVIEW_AE_PERCENTILE:g}th pct of normal); Immediate = score > "
               f"{det.th.high:.3f} ({C.HIGH_AE_PERCENTILE:g}th pct) or classifier ≥ "
               f"{det.th.clf_high:.0%} confident.")
    progress_slot = st.empty()

# ------------------------------------------------------------ advance the stream
TICK = 0.5   # seconds between screen updates while playing
just_finished = False
if ss.playing and ss.cursor < len(stream):
    n = max(1, int(speed * TICK))
    batch = stream.iloc[ss.cursor:ss.cursor + n]
    ss.scored.append(det.score(batch))
    ss.cursor += len(batch)
    if ss.cursor >= len(stream):
        ss.playing = False
        just_finished = True       # redraw once so the button shows "Start" again

progress_slot.progress(ss.cursor / len(stream), text=f"{ss.cursor:,} / {len(stream):,} windows")

scored = pd.concat(ss.scored, ignore_index=True) if ss.scored else None
if scored is not None:
    # A click during playback can briefly overlap two page updates, which may score
    # the same batch twice. Keep each traffic window once.
    scored = (scored.drop_duplicates(subset="window", keep="last")
                    .sort_values("window").reset_index(drop=True))

# Build alert dicts for every flagged window so far (cheap: a few hundred)
alerts = []
if scored is not None:
    flagged = scored[scored[tier_col] != ""]
    for k, (_, r) in enumerate(flagged.iterrows(), start=1):
        alerts.append(make_alert(r, r[tier_col], k, det.th))

# ------------------------------------------------------------ header
st.title("🛡️ IoT Network Anomaly Detection")
st.caption("Autoencoder (learns normal traffic) + attack-type classifier, replaying "
           "CICIoT2023 test traffic. Ground truth is shown only because this is a labelled replay.")

tab_live, tab_detail, tab_results = st.tabs(["Live monitor", "Alert details", "Model results"])

# ------------------------------------------------------------ live monitor
with tab_live:
    if scored is None:
        st.info("Press **▶ Start** in the sidebar to begin replaying traffic.")
    else:
        current = stream.iloc[min(ss.cursor, len(stream)) - 1]
        st.markdown(f"**Current traffic phase (ground truth):** {current['phase']}")

        att = scored["true_category"] != "Benign"
        fl = scored[tier_col] != ""
        hi = scored[tier_col] == "High"
        k = st.columns(5)
        k[0].metric("Windows analysed", f"{len(scored):,}")
        k[1].metric("Immediate alerts", f"{int(hi.sum()):,}")
        k[2].metric("Review alerts", f"{int((fl & ~hi).sum()):,}")
        k[3].metric("Attack windows caught", f"{fl[att].mean():.0%}" if att.any() else "–")
        k[4].metric("False alarms (normal flagged)", f"{fl[~att].mean():.2%}" if (~att).any() else "–")

        # Score timeline
        fig = go.Figure()
        # shade attack phases
        bounds = stream.groupby((stream["phase"] != stream["phase"].shift()).cumsum()).agg(
            start=("window", "min"), end=("window", "max"), phase=("phase", "first"),
            label=("phase_label", "first"))
        k_att = 0
        for _, b in bounds.iterrows():
            if b["label"] != "Normal" and b["start"] <= scored["window"].max():
                fig.add_vrect(x0=b["start"], x1=min(b["end"], scored["window"].max()),
                              fillcolor="#F2B8B5", opacity=0.25, line_width=0)
                fig.add_annotation(x=b["start"], y=1.02 if k_att % 2 == 0 else 1.10,
                                   xref="x", yref="paper", xanchor="left", yanchor="bottom",
                                   text=SHORT_PHASE.get(b["phase"], b["phase"]),
                                   showarrow=False, font=dict(size=11, color="#8C2D2A"))
                k_att += 1
        for tier, name in (("", "No alert"), ("Review", "Review"), ("High", "Immediate")):
            part = scored[scored[tier_col] == tier]
            if len(part):
                fig.add_trace(go.Scattergl(
                    x=part["window"], y=part["ae_score"], mode="markers", name=name,
                    marker=dict(size=4 if tier == "" else 6, color=TIER_COLORS[tier]),
                    customdata=np.stack([part["true_label"], part["alert_type"]], axis=1),
                    hovertemplate="window %{x}<br>score %{y:.3f}<br>truth %{customdata[0]}"
                                  "<br>predicted %{customdata[1]}<extra></extra>"))
        fig.add_hline(y=det.th.review, line_dash="dot", line_color="#DD8452")
        fig.add_hline(y=det.th.high, line_dash="dash", line_color="#C44E52")
        # Label the lines with explicit annotations: on a log axis Plotly expects
        # annotation y in log10 units (add_hline's own labels land in the wrong place).
        for val, label, color in ((det.th.review, "Review threshold", "#B86A1E"),
                                  (det.th.high, "Immediate threshold", "#A33A3D")):
            fig.add_annotation(x=0, xref="paper", y=float(np.log10(val)), yref="y",
                               text=label, showarrow=False, xanchor="left",
                               yanchor="bottom", font=dict(size=11, color=color))
        ticks = [0.001, 0.01, 0.1, 1, 10, 100]
        fig.update_layout(height=420, margin=dict(l=10, r=10, t=60, b=10),
                          yaxis=dict(type="log", title="Anomaly score (log)",
                                     tickvals=ticks, ticktext=[f"{t:g}" for t in ticks]),
                          xaxis_title="Traffic window", legend_orientation="h",
                          legend_y=-0.18, xaxis_range=[0, len(stream)])
        st.plotly_chart(fig)

        left, right = st.columns([3, 2])
        with left:
            st.subheader("Alert feed (latest first)")
            feed = [a for a in alerts if show_review or a["tier"] == "High"]
            if feed:
                df = pd.DataFrame([{
                    "Window": a["window"], "Severity": a["severity"],
                    "Priority": TIER_LABEL[a["tier"]],
                    "Type": a["attack_type"], "ATT&CK": a["mitre_technique"].split()[0],
                    "Detected by": SHORT_SOURCE.get(a["detected_by"], a["detected_by"]),
                    "Top feature": (f"{a['top_abnormal_features'][0]['feature']} "
                                    f"({a['top_abnormal_features'][0]['times_normal_error']}×)"),
                    "Truth": a["ground_truth"],
                    "Real?": "✅" if a["is_true_attack"] else "❌ false alarm",
                } for a in reversed(feed[-200:])])
                st.dataframe(style_severity(df), hide_index=True, height=360)
                st.caption("Priority: Immediate = look now, Review = logged for later. Severity = how "
                           "damaging this attack type is. ATT&CK = MITRE technique ID. "
                           "Full details in the Alert details tab.")
            else:
                st.write("No alerts yet.")
        with right:
            st.subheader("Alerts by predicted type")
            if alerts:
                adf = pd.DataFrame(alerts)
                adf["priority"] = adf["tier"].map(TIER_LABEL)
                counts = adf.groupby(["attack_type", "priority"]).size().reset_index(name="alerts")
                bar = px.bar(counts, x="alerts", y="attack_type", color="priority", orientation="h",
                             color_discrete_map={"Immediate": TIER_COLORS["High"],
                                                 "Review": TIER_COLORS["Review"]})
                bar.update_layout(height=360, margin=dict(l=10, r=10, t=10, b=10),
                                  yaxis_title="", xaxis_title="Alerts")
                st.plotly_chart(bar)

# ------------------------------------------------------------ alert details
with tab_detail:
    if not alerts:
        st.info("No alerts yet. Start the replay first.")
    else:
        # ---- filters
        f1, f2, f3 = st.columns([2, 3, 1.4])
        sev_present = [s for s in reversed(C.SEVERITY_ORDER) if any(a["severity"] == s for a in alerts)]
        sev_sel = f1.multiselect("Severity", sev_present, default=sev_present)
        types_present = sorted({a["attack_type"] for a in alerts})
        type_sel = f2.multiselect("Attack type", types_present, default=types_present)
        inc_review = f3.checkbox("Include 'Review' alerts", value=False)
        rows = [a for a in reversed(alerts)
                if a["severity"] in sev_sel and a["attack_type"] in type_sel
                and (inc_review or a["tier"] == "High")]
        st.caption(f"{len(rows):,} alerts (latest first). **Click a row** to see its details on the right. "
                   "Tip: pause the replay first so the list stops changing.")

        left, right = st.columns([3, 2], gap="large")
        with left:
            table = pd.DataFrame([{
                "Window": a["window"], "Severity": a["severity"], "Type": a["attack_type"],
                "ATT&CK": a["mitre_technique"].split()[0],
                "Detected by": SHORT_SOURCE.get(a["detected_by"], a["detected_by"]),
                "Confidence": f"{a['classifier_confidence']:.0%}",
                "Priority": TIER_LABEL[a["tier"]], "Truth": a["ground_truth"],
            } for a in rows[:500]])
            event = None
            if len(table):
                key = f"alert_table_{len(rows)}_{'-'.join(sev_sel)}_{'-'.join(type_sel)}_{inc_review}"
                event = st.dataframe(style_severity(table), hide_index=True, height=560,
                                     on_select="rerun", selection_mode="single-row", key=key)
            else:
                st.write("No alerts match the filters.")
            if event is not None and event.selection.rows:
                ss.sel_window = int(table.iloc[event.selection.rows[0]]["Window"])

        with right:
            by_window = {a["window"]: a for a in alerts}
            a = by_window.get(ss.get("sel_window"))
            if a is None and rows:
                a = rows[0]                      # default: the latest alert in the list
            if a is None:
                st.write("Select an alert.")
            else:
                color = SEV_COLORS[a["severity"]]
                st.markdown(
                    f"<div style='background:{color['bg']};color:{color['fg']};padding:10px 14px;"
                    f"border-radius:8px;font-size:1.15rem;font-weight:600'>"
                    f"{a['severity']} · {a['attack_type']} · window {a['window']}</div>",
                    unsafe_allow_html=True)
                st.markdown(f"**MITRE ATT&CK:** {a['mitre_technique']}  \n"
                            f"**Detected by:** {a['detected_by']}  ·  "
                            f"**Classifier confidence:** {a['classifier_confidence']:.0%}  ·  "
                            f"**Score:** {a['score_vs_threshold']}× the review threshold  \n"
                            f"**Priority:** {TIER_LABEL[a['tier']]}  ·  "
                            f"**Ground truth:** {a['ground_truth']}")

                st.markdown("**Why it was flagged**")
                tf = pd.DataFrame(a["top_abnormal_features"])
                fb = px.bar(tf, x="times_normal_error", y="feature", orientation="h",
                            labels={"times_normal_error": "Reconstruction error vs normal (×)",
                                    "feature": ""})
                fb.update_traces(marker_color="#748FFC")   # neutral blue: keep red for severity only
                fb.update_layout(height=190, margin=dict(l=10, r=10, t=5, b=10))
                st.plotly_chart(fb, key=f"why_{a['window']}")

                st.markdown("**🤖 AI analyst**")
                llm = ss.setdefault("llm", {})
                exp = llm.get(a["window"])
                if exp is None:
                    if st.button("Explain with AI", type="primary", key=f"explain_{a['window']}"):
                        with st.spinner("Asking the AI analyst..."):
                            exp = llm[a["window"]] = explain_alert(a)
                if exp:
                    if exp["source"] == "template":
                        st.warning("AI unavailable, showing the standard explanation instead. "
                                   f"Reason: {exp['error'] or 'unknown'}")
                    st.markdown(f"**Summary:** {exp['summary']}")
                    st.markdown(f"**Why:** {exp['why_flagged']}")
                    st.markdown("**Recommended actions:**  \n" + "  \n".join(
                        f"{i}. {s}" for i, s in enumerate(exp["remediation"], 1)))
                    if exp.get("caveat"):
                        st.caption(f"⚠️ {exp['caveat']}")
                    src_txt = {"groq": f"Groq · {exp.get('model')} · {exp.get('latency_s')} s",
                               "cache": f"Groq (saved answer) · {exp.get('model')}",
                               "template": "Standard template (no AI)"}[exp["source"]]
                    st.caption(f"Source: {src_txt}. The AI only explains; detection and attack "
                               "type come from our models, and it never sees the ground truth.")
                else:
                    st.markdown("**Standard remediation for this attack type:**  \n" + "  \n".join(
                        f"- {s}" for s in a["suggested_remediation"]))
                    st.caption("Press **Explain with AI** for an explanation of this specific alert "
                               "(one API call; answers are saved, so repeats are free).")
                with st.expander("Alert as structured data (JSON)"):
                    st.json(a)

# ------------------------------------------------------------ model results
with tab_results:
    st.subheader("Offline evaluation")
    res_dir = C.RESULTS_DIR
    rows = []
    for key, name in (("autoencoder", "Autoencoder"), ("ocsvm", "One-Class SVM"),
                      ("pca", "PCA reconstruction"), ("iforest", "Isolation Forest")):
        p = res_dir / f"{key}.json"
        if p.exists():
            r = json.loads(p.read_text())
            rows.append({"Model": name, "Attacks caught": f"{r['detection_rate']:.1%}",
                         "False alarms": f"{r['false_alarm_rate']:.2%}",
                         "ROC-AUC": f"{r['roc_auc']:.3f}", "PR-AUC": f"{r['pr_auc']:.3f}"})
    clf_p = res_dir / "classifier.json"
    if clf_p.exists():
        cj = json.loads(clf_p.read_text())
        for h in cj.get("hybrid", []):
            if h["classifier_confidence"] == 0.99:
                rows.insert(0, {"Model": "Hybrid (autoencoder OR classifier ≥ 0.99)",
                                "Attacks caught": f"{h['detection_rate']:.1%}",
                                "False alarms": f"{h['false_alarm_rate']:.2%}",
                                "ROC-AUC": "–", "PR-AUC": "–"})
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True)
    figs = [("roc_pr_curves.png", "ROC and precision-recall curves"),
            ("pipeline_outcomes.png", "Full pipeline outcomes per attack type"),
            ("zero_day.png", "Zero-day test"),
            ("poisoning.png", "Poisoning test"),
            ("alert_volume.png", "Alert volume vs threshold"),
            ("classifier_confusion.png", "Classifier confusion matrix"),
            ("detection_by_category.png", "Detection per attack category (all detectors)")]
    for f, cap in figs:
        p = C.FIGURES_DIR / f
        if p.exists():
            st.markdown(f"#### {cap}")
            _, mid, _ = st.columns([1, 6, 1])
            mid.image(str(p))

# ------------------------------------------------------------ keep playing
if ss.playing:
    time.sleep(TICK)
    st.rerun()
elif just_finished:
    st.rerun()
