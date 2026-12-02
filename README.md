# Network Anomaly Detection using Autoencoders

An IoT network intrusion detection system that **learns what normal traffic looks like**, flags traffic that doesn't fit (including attack types it has never seen), **names the likely attack type**, maps it to **MITRE ATT&CK**, and uses an **LLM (Groq)** to explain each alert and suggest remediation. Results are shown in a live **Streamlit dashboard**.

**Dataset:** CICIoT2023 (Canadian Institute for Cybersecurity): 33 attacks in 7 categories (DDoS, DoS, Recon, Web, Brute Force, Spoofing, Mirai) plus benign traffic, from 105 IoT devices.

## How it works
```
Traffic windows (31 features)
   │
   ├─► Autoencoder (trained on normal traffic only) ─► anomaly score + per-feature error
   │
   ├─► Attack-type classifier (gradient boosting) ─► DDoS / DoS / Mirai / Recon / ... + confidence
   │
   ├─► Hybrid alert rule: autoencoder flags it OR the classifier is ≥ 99% sure it's an attack
   │       Immediate = score > 99.9th pct of normal, or confident classifier
   │       Review    = score > 99th pct of normal
   │
   ├─► Explainable alert: severity, ATT&CK technique, top abnormal features, remediation
   │
   └─► AI alert analyst (Groq, on demand): plain-English summary + remediation checklist
```

## Key results (held-out test set)
| | Attacks caught | False alarms |
|---|---|---|
| Autoencoder alone | 62.3% | 0.91% |
| **Hybrid (autoencoder OR classifier ≥ 0.99)** | **76.9%** | **0.91%** |
| One-Class SVM / PCA / Isolation Forest (baselines) | 61.1% / 35.8% / 29.4% | ~1% |

- The autoencoder has the best ROC-AUC (0.937) and PR-AUC (0.980) of the four detectors.
- **Data poisoning:** hiding just 1% attack traffic in the "normal" training data drops detection from 62% to 18%.
- **Dataset shortcut found and removed:** the window-size feature (`Number`) alone separated floods from normal traffic (AUC 1.0).
- **AI analyst:** 20 of 20 alerts explained, median latency 0.77 s, no invented details.

Full numbers: `reports/detection_results.md`, `reports/evaluation_results.md`, `reports/llm_eval.md`.

## Project layout
```
../CSV/                    CICIoT2023 CSVs, one folder per label (outside the repo; auto-detected)
src/config.py              all settings (sampling, thresholds, scenario, models, Groq)
src/data_loader.py         loads and samples the CSVs (label = folder name)
src/eda.py                 data exploration + shortcut/leakage check
src/preprocess.py          cleaning, splits, scaling
src/models/autoencoder.py  PyTorch autoencoder (train, score, save/load)
src/models/classifier.py   attack-type classifier + "Unknown" rule
src/detection.py           shared metrics, thresholds, charts
src/train_ae.py            train the autoencoder
src/baselines.py           PCA, Isolation Forest, One-Class SVM baselines
src/train_classifier.py    classifier + full pipeline + hybrid alerting
src/experiments/           zero-day, poisoning and AI-analyst evaluations
src/evaluate.py            ROC/PR curves, per-attack detection, alert volume, summary report
src/live.py                live detection engine + demo scenario + alert builder
src/replay.py              terminal replay (quick check / backup demo)
src/llm_analyst.py         Groq AI alert analyst with cache + fallback
dashboard/app.py           Streamlit dashboard
docs/                      threat model, data notes
reports/                   results (JSON + Markdown) and figures
```

## Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
- Put the CICIoT2023 `CSV` folder next to this repo, or set `NAD_RAW_DIR` to its location.
- For the AI analyst, create `.env` with `GROQ_API_KEY=gsk_...` (see `.env.example`). It's excluded from git.
- Training runs on the CPU, because the Mac GPU backend (MPS) crashed with this PyTorch/macOS combination. If XGBoost can't load (missing `libomp`), the classifier falls back to scikit-learn automatically.

## Running the pipeline
Run these in order. Each step reads the previous step's outputs.

| Step | Command | Time | Output |
|---|---|---|---|
| 1. Explore data | `python -m src.eda` | ~1 min | `reports/eda_summary.md` |
| 2. Preprocess | `python -m src.preprocess` | ~1–2 min | `data/processed/*`, `models/scaler.joblib` |
| 3. Autoencoder | `python -m src.train_ae` | ~1 min | `models/autoencoder.pt`, thresholds |
| 4. Baselines | `python -m src.baselines` | ~1–3 min | `reports/detection_results.md` |
| 5. Classifier + hybrid | `python -m src.train_classifier` | ~1–3 min | `models/classifier.joblib` |
| 6. Zero-day test | `python -m src.experiments.zero_day` | ~3 min | `reports/results/zero_day.json` |
| 7. Poisoning test | `python -m src.experiments.poisoning` | ~5 min | `reports/results/poisoning.json` |
| 8. Evaluation report | `python -m src.evaluate` | <1 min | `reports/evaluation_results.md` |
| 9. AI analyst check | `python -m src.experiments.llm_eval` | ~1 min | `reports/llm_eval.md` |
| 10. Terminal replay | `python -m src.replay` | ~10 s | summary per attack phase |
| 11. Dashboard | `streamlit run dashboard/app.py` | — | http://localhost:8501 |

`python -m src.train_ae --quick` runs a 1-minute smoke test.

## Dashboard
- **Live monitor:** replays a scenario (normal → port scan → brute force → DDoS → ARP spoofing → Mirai → SQL injection → normal) through the real models. It shows KPIs, an anomaly-score timeline, a live alert feed and alerts by type.
- **Alert details:** a filterable alert inbox. Click an alert to see why it was flagged (top abnormal features), its ATT&CK technique, and an on-demand **Explain with AI**.
- **Model results:** detector comparison and all evaluation charts.
- **Sidebar:** start, pause, speed, jump to end, and hybrid vs autoencoder-only alerting.

## Main settings (`src/config.py`)
- Sampling: `MAX_BENIGN_ROWS`, `ROWS_PER_ATTACK_LABEL`, `DROP_COLUMNS`
- Thresholds: `THRESHOLD_PERCENTILE`, `HIGH_AE_PERCENTILE`, `HIGH_CLF_CONFIDENCE`
- Demo scenario: `SCENARIO`
- AI analyst: `GROQ_MODELS`, `GROQ_TIMEOUT_S`

## Limitations
- CICIoT2023 is a lab testbed with no timestamps or IP addresses. The "live" stream is a replay of pre-computed feature windows, and alerts are identified by window number.
- Quiet attacks (spoofing, web attacks) look like normal traffic to the autoencoder. The hybrid rule recovers spoofing, but web attacks remain hard.
- The autoencoder is very sensitive to poisoned training data. The "normal" baseline must be collected and checked carefully.
- The AI analyst explains alerts; it does not detect them. Its wording around the error numbers is sometimes loose.
