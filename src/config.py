"""Central settings for the project. Change values here, not inside scripts."""
from pathlib import Path

import os

ROOT = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT / "data" / "processed"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"
FIGURES_DIR = REPORTS_DIR / "figures"


def raw_dir() -> Path:
    """Where the CICIoT2023 'CSV' folder lives (one sub-folder per label).

    Order of preference: NAD_RAW_DIR env var, data/raw inside the repo,
    then a 'CSV' folder next to the repo (your current layout).
    """
    if os.environ.get("NAD_RAW_DIR"):
        return Path(os.environ["NAD_RAW_DIR"]).expanduser()
    inside = ROOT / "data" / "raw"
    if any(d.is_dir() for d in inside.glob("*")):
        return inside
    return ROOT.parent / "CSV"


SEED = 42

# ---- Loading -----------------------------------------------------------
# Benign is the scarce, important class: keep up to this many rows (None = all).
MAX_BENIGN_ROWS: int | None = 600_000
# For each attack folder, read at most this many CSV files and keep this many rows.
MAX_FILES_PER_ATTACK_LABEL = 2
ROWS_PER_ATTACK_LABEL = 30_000

LABEL_COL = "label"
BENIGN_LABEL = "BenignTraffic"

# ---- Splits ------------------------------------------------------------
BENIGN_TRAIN_FRAC = 0.70   # autoencoder training (normal only)
BENIGN_VAL_FRAC = 0.15     # threshold selection (normal only)
#                  remaining 0.15 -> test set
ATTACK_CAP_PER_LABEL = 30_000   # cap per fine-grained attack label
ATTACK_CLF_TRAIN_FRAC = 0.60    # attacks used to train the classifier;
#                                 the rest go to the test set

# ---- Features ----------------------------------------------------------
# Columns to drop before modelling (decided from the data exploration / EDA).
# CICIoT2023 computes features over packet windows: 10 packets for benign and
# most attacks, but 100 packets for the high-volume DoS/DDoS/Mirai floods.
# "Number" is literally that window size, and the sum/count columns scale with
# it, so they reveal the label through HOW the data was recorded, not through
# attack behaviour. We keep the per-packet averages and flag ratios instead.
# See docs/data_notes.md.
DROP_COLUMNS: list[str] = [
    "Number",       # window size: 10 vs 100 -> perfect label shortcut
    "Tot sum",      # sum of packet sizes over the window (scales with window)
    "ack_count", "syn_count", "fin_count", "rst_count",  # per-window counts
]

# Single-feature AUC above this is flagged as a possible shortcut feature
SHORTCUT_AUC_FLAG = 0.99

# ---- Anomaly detection models ------------------------------------------
RESULTS_DIR = REPORTS_DIR / "results"     # one JSON of metrics per model

# Alarm threshold = this percentile of anomaly scores on NORMAL validation
# traffic. 99 -> about 1 in 100 normal flows raises a (false) alarm.
THRESHOLD_PERCENTILE = 99.0

# Autoencoder: 31 -> 24 -> 16 -> 8 -> 16 -> 24 -> 31
AE_HIDDEN = [24, 16]
AE_LATENT = 8
AE_EPOCHS = 300         # upper limit; early stopping ends sooner (an epoch takes ~0.2 s on CPU)
AE_PATIENCE = 10        # stop after this many epochs without improvement
AE_BATCH_SIZE = 1024
AE_LR = 1e-3

# Baselines
IFOREST_TREES = 200
OCSVM_TRAIN_ROWS = 20_000   # One-Class SVM is slow; train on a sample
OCSVM_NU = 0.01
PCA_COMPONENTS = AE_LATENT  # same "squeeze" size as the autoencoder, for fairness

# ---- Attack-type classifier and security experiments --------------------
CLF_BENIGN_ROWS = 60_000      # normal rows added so the classifier can say "Benign"
CLF_CONFIDENCE = 0.60         # below this top-class probability -> "Unknown"
CLF_PARAMS = dict(n_estimators=300, max_depth=8, learning_rate=0.1)
ZERO_DAY_PARAMS = dict(n_estimators=150, max_depth=8, learning_rate=0.1)  # faster, 7 retrains

# Poisoning: share of the autoencoder's "normal" training data that is secretly attack traffic
POISON_LEVELS = [0.0, 0.01, 0.05, 0.10]       # random mix of all attack types
POISON_TARGETED_CATEGORY = "Mirai"            # attacker's own botnet traffic during collection
POISON_TARGETED_LEVELS = [0.01, 0.05]

# Alert-volume scenarios: traffic windows (rows) per day. Each row summarises
# a small window of packets, so these are rough, clearly-labelled assumptions.
TRAFFIC_SCENARIOS = {"Smart home": 100_000, "Small office": 1_000_000,
                     "Large network": 10_000_000}

# ---- Live replay + dashboard ------------------------------------------
# Alert tiers (chosen from the evaluation results):
#   High   = autoencoder score above the 99.9th pct of normal, OR classifier
#            >= HIGH_CLF_CONFIDENCE that it's an attack (hybrid rule)
#   Review = autoencoder score above the 99th pct (logged for later review)
HIGH_AE_PERCENTILE = 99.9
HIGH_CLF_CONFIDENCE = 0.99
REVIEW_AE_PERCENTILE = 99.0

# Demo scenario: phases of traffic replayed in order. Attack rows are mixed
# into normal background traffic at `share`. Labels are CICIoT2023 test rows.
SCENARIO = [
    {"phase": "Normal traffic",               "label": None,                  "windows": 300, "share": 0.0},
    {"phase": "Reconnaissance: port scan",    "label": "Recon-PortScan",      "windows": 200, "share": 0.35},
    {"phase": "Brute force on a login",       "label": "DictionaryBruteForce", "windows": 150, "share": 0.35},
    {"phase": "Normal traffic",               "label": None,                  "windows": 150, "share": 0.0},
    {"phase": "DDoS: SYN flood",              "label": "DDoS-SYN_Flood",      "windows": 200, "share": 0.70},
    {"phase": "ARP spoofing (man-in-the-middle)", "label": "MITM-ArpSpoofing", "windows": 150, "share": 0.35},
    {"phase": "Mirai botnet flood",           "label": "Mirai-greeth_flood",  "windows": 200, "share": 0.60},
    {"phase": "Web attack: SQL injection",    "label": "SqlInjection",        "windows": 150, "share": 0.35},
    {"phase": "Normal traffic",               "label": None,                  "windows": 150, "share": 0.0},
]

# Severity by attack type (High-tier alerts); Review-tier alerts drop one level
SEVERITY = {"Mirai": "Critical", "DDoS": "High", "DoS": "High", "BruteForce": "High",
            "Web": "High", "Spoofing": "High", "Recon": "Medium", "Unknown": "Medium",
            "Benign": "Low"}
SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]

# Template remediation steps (shown in alerts; the AI alert analyst refines these and
# they are its fallback if the API is unavailable)
REMEDIATION = {
    "DDoS": ["Rate-limit or block the flooding sources at the gateway/firewall",
             "Enable SYN cookies / flood protection on the targeted service",
             "Contact the ISP or upstream provider if the link is saturated"],
    "DoS": ["Block or rate-limit the source address",
            "Check the targeted device/service is still responding; restart if needed",
            "Enable per-source connection limits"],
    "Mirai": ["Isolate the infected IoT device from the network (VLAN/quarantine)",
              "Factory-reset the device and change default credentials",
              "Block outbound traffic from IoT devices except to known services"],
    "Recon": ["Identify the scanning source; block it if external or unknown",
              "Review which ports/services are exposed and close unused ones",
              "Watch for follow-up attacks from the same source"],
    "BruteForce": ["Block the source after repeated failed logins",
                   "Force a password change and enable MFA on the targeted account",
                   "Disable password login where keys/certificates can be used"],
    "Web": ["Block the source and review web server/application logs",
            "Check the device's web interface for unexpected changes or files",
            "Patch the device firmware / web application"],
    "Spoofing": ["Check ARP/DNS tables for forged entries; flush caches",
                 "Enable dynamic ARP inspection / DNSSEC where available",
                 "Locate and isolate the device sending the forged replies"],
    "Unknown": ["Capture traffic from the source for manual analysis",
                "Compare with the device's normal behaviour; isolate if in doubt",
                "Escalate to a security analyst"],
}

# ---- AI alert analyst (Groq) -------------------------------------------
# Tried in order; llama-3.3-70b was retired by Groq in Aug 2026.
GROQ_MODELS = ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]
GROQ_TIMEOUT_S = 20
GROQ_MAX_TOKENS = 1200

# --quick mode (smoke test): train on a small sample, few epochs
QUICK_TRAIN_ROWS = 50_000
QUICK_EPOCHS = 3


def label_to_category(label: str) -> str:
    """Map CICIoT2023's 34 fine-grained labels to 8 categories."""
    l = str(label).strip()
    low = l.lower()
    if l == BENIGN_LABEL or low.startswith("benign"):
        return "Benign"
    if low.startswith("ddos"):
        return "DDoS"
    if low.startswith("dos"):
        return "DoS"
    if low.startswith("mirai"):
        return "Mirai"
    if low.startswith("recon") or "vulnerabilityscan" in low:
        return "Recon"
    if "spoofing" in low or low.startswith("mitm"):
        return "Spoofing"
    if "bruteforce" in low:
        return "BruteForce"
    if any(k in low for k in ("sqlinjection", "xss", "commandinjection",
                              "backdoor", "uploading", "browserhijacking")):
        return "Web"
    return "Other"


# MITRE ATT&CK mapping used in alerts and the report
ATTACK_MITRE = {
    "DDoS": ("T1498", "Network Denial of Service"),
    "DoS": ("T1499", "Endpoint Denial of Service"),
    "Recon": ("T1046", "Network Service Discovery"),
    "BruteForce": ("T1110", "Brute Force"),
    "Web": ("T1190", "Exploit Public-Facing Application"),
    "Spoofing": ("T1557", "Adversary-in-the-Middle"),
    "Mirai": ("T1584.005", "Compromise Infrastructure: Botnet"),
}
