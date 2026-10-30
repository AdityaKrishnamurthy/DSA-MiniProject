"""Clean timestamped CICFlowMeter exports for model evaluation and replay."""
from pathlib import Path

import numpy as np
import pandas as pd

from .download import CAPTURES, DATA_DIR

REPLAY_COLUMNS = ("Source IP", "Destination Port", "Protocol")
COUNTS = (
    "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Flow Duration", "SYN Flag Count",
)
ADDITIONAL_FEATURES = (
    "Fwd Packet Length Max", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow IAT Mean", "Flow IAT Std", "Fwd IAT Mean", "Bwd IAT Mean",
    "FIN Flag Count", "ACK Flag Count", "Flow Bytes/s", "Flow Packets/s",
)
REQUIRED_COLUMNS = {"Timestamp", "Label", *REPLAY_COLUMNS, *COUNTS, *ADDITIONAL_FEATURES}


def attack_family(label: pd.Series) -> pd.Series:
    names = label.str.strip().str.casefold()
    family = pd.Series("Other Attack", index=label.index)
    family[names.eq("benign")] = "Benign"
    family[names.str.startswith(("dos", "ddos")) | names.eq("heartbleed")] = "DoS/DDoS"
    family[names.eq("portscan")] = "PortScan"
    return family


def read_capture(path: Path) -> tuple[pd.DataFrame, dict]:
    frame = pd.read_csv(path, usecols=lambda column: column.strip() in REQUIRED_COLUMNS, encoding="cp1252")
    frame.columns = frame.columns.str.strip()
    missing = REQUIRED_COLUMNS.difference(frame)
    if missing:
        raise ValueError(f"{path.name} is missing required headers: {', '.join(sorted(missing))}")
    raw_count = len(frame)
    frame["Label"] = frame["Label"].str.strip().replace("", np.nan)
    timestamp = pd.to_datetime(frame["Timestamp"], format="mixed", dayfirst=True, errors="coerce")
    # These day-shift exports use a 12-hour clock without AM or PM. The selected captures
    # start after 08:00 and finish before 20:00, so hours 01 to 07 belong to the afternoon.
    frame["Timestamp"] = timestamp.where(timestamp.dt.hour.ge(8), timestamp + pd.Timedelta(hours=12))
    numeric_columns = ["Destination Port", "Protocol", *COUNTS, *ADDITIONAL_FEATURES]
    frame[numeric_columns] = frame[numeric_columns].apply(pd.to_numeric, errors="coerce")
    frame = frame.replace([np.inf, -np.inf], np.nan).dropna()
    frame = frame.loc[(frame[numeric_columns] >= 0).all(axis=1)
                      & (frame["Total Fwd Packets"] + frame["Total Backward Packets"] > 0)]
    valid_count = len(frame)
    frame = frame.drop_duplicates().sort_values("Timestamp", kind="stable").reset_index(drop=True)
    frame["family"] = attack_family(frame["Label"])
    stats = {
        "raw": raw_count,
        "invalid": raw_count - valid_count,
        "duplicate": valid_count - len(frame),
        "clean": len(frame),
        "labels": {name: int(count) for name, count in frame["Label"].value_counts().items()},
    }
    return frame, stats


def load_captures(data_dir: Path = DATA_DIR) -> tuple[dict[str, pd.DataFrame], dict]:
    frames = {}
    counts = {}
    for capture, name in CAPTURES.items():
        frames[capture], counts[capture] = read_capture(data_dir / name)
    return frames, counts
