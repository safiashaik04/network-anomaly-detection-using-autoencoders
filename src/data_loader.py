"""Load CICIoT2023 CSVs into one DataFrame.

Expected layout (the per-attack CSV release of CICIoT2023):
    CSV/
      Benign_Final/BenignTraffic.pcap.csv, BenignTraffic1.pcap.csv, ...
      DDoS-SYN_Flood/DDoS-SYN_Flood.pcap.csv, ...
      Recon-PortScan/Recon-PortScan.pcap.csv
      ...
These files have NO label column: the folder name is the label.

We keep up to MAX_BENIGN_ROWS benign rows and sample up to
ROWS_PER_ATTACK_LABEL rows from each attack folder, then add a `label`
and a `category` column (DDoS, DoS, Recon, ...).
"""
import re
from pathlib import Path

import numpy as np
import pandas as pd

from src import config as C


def _natural_key(p: Path):
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", p.name)]


def label_folders(raw_dir: Path | None = None) -> list[Path]:
    raw_dir = raw_dir or C.raw_dir()
    folders = sorted(d for d in raw_dir.iterdir() if d.is_dir() and any(d.glob("*.csv")))
    if not folders:
        raise FileNotFoundError(
            f"No label folders with CSV files found in {raw_dir}. "
            "Point NAD_RAW_DIR (or config.RAW_DIR) at the CICIoT2023 'CSV' folder."
        )
    return folders


def folder_to_label(folder: Path) -> str:
    name = folder.name
    return C.BENIGN_LABEL if name.lower().startswith("benign") else name


def _read(files: list[Path]) -> pd.DataFrame:
    parts = []
    for f in files:
        df = pd.read_csv(f, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        parts.append(df)
    df = pd.concat(parts, ignore_index=True)
    return df.apply(pd.to_numeric, errors="coerce").astype("float32")


def load_raw(seed: int = C.SEED, verbose: bool = True) -> pd.DataFrame:
    parts = []
    for folder in label_folders():
        label = folder_to_label(folder)
        files = sorted(folder.glob("*.csv"), key=_natural_key)
        is_benign = label == C.BENIGN_LABEL
        if not is_benign:
            files = files[:C.MAX_FILES_PER_ATTACK_LABEL]
        df = _read(files)
        cap = C.MAX_BENIGN_ROWS if is_benign else C.ROWS_PER_ATTACK_LABEL
        n_total = len(df)
        if cap is not None and len(df) > cap:
            df = df.sample(cap, random_state=seed)
        df[C.LABEL_COL] = label
        parts.append(df)
        if verbose:
            print(f"{label:<28} {len(files):>2} file(s) {n_total:>9,} rows -> kept {len(df):>9,}")

    data = pd.concat(parts, ignore_index=True)
    data["category"] = data[C.LABEL_COL].map(C.label_to_category)
    if verbose:
        print(f"Total: {len(data):,} rows, {len(feature_columns(data))} features")
    return data


def feature_columns(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c not in (C.LABEL_COL, "category")]


def save_df(df: pd.DataFrame, path: Path) -> Path:
    """Save as parquet (fast, small). Falls back to compressed CSV if pyarrow is missing."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        df.to_parquet(path.with_suffix(".parquet"), index=False)
        return path.with_suffix(".parquet")
    except ImportError:
        out = path.with_suffix(".csv.gz")
        df.to_csv(out, index=False)
        return out


def load_df(path: Path) -> pd.DataFrame:
    pq = path.with_suffix(".parquet")
    if pq.exists():
        return pd.read_parquet(pq)
    return pd.read_csv(path.with_suffix(".csv.gz"))
