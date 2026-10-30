"""Read a position in a prerecorded scored flow stream."""
from pathlib import Path
import json

import pandas as pd

from src.config import BASE_DIR, SLIDING_WINDOW_SIZE

REPLAY_FILES = {"Synthetic": "synthetic.json", "CIC-IDS2017": "cicids.json"}
REPLAY_DIR = Path(BASE_DIR) / "dashboard" / "replay_samples"


def read_replay(name: str) -> list[dict]:
    with (REPLAY_DIR / REPLAY_FILES[name]).open(encoding="utf-8") as handle:
        return json.load(handle)


def replay_snapshot(records: list[dict], position: int) -> tuple[dict, pd.DataFrame, pd.DataFrame]:
    frame = pd.DataFrame.from_records(records[:max(0, position)])
    if frame.empty:
        return {"transport_mode": "replay"}, frame, frame
    throughput = frame["throughput_kbps"]
    frame["rolling_avg_kbps"] = throughput.rolling(SLIDING_WINDOW_SIZE, min_periods=1).mean().round(2)
    recent = frame["is_anomaly"].tail(SLIDING_WINDOW_SIZE)
    anomalies = int(recent.sum())
    alerts = frame.loc[frame["is_anomaly"] == 1, "attack_type"].value_counts().rename_axis("attack_type").reset_index(name="count")
    level = "CRITICAL ATTACK" if anomalies >= 5 else "SUSPICIOUS" if anomalies >= 2 else "NORMAL"
    return ({
        "last_updated": frame["timestamp"].iloc[-1],
        "transport_mode": "replay",
        "total_events": len(frame),
        "total_anomalies": int(frame["is_anomaly"].sum()),
        "current_kbps": float(throughput.iloc[-1]),
        "rolling_avg_kbps": float(frame["rolling_avg_kbps"].iloc[-1]),
        "peak_kbps": float(throughput.max()),
        "recent_anomaly_rate": 100 * anomalies / len(recent),
        "threat_level": level,
    }, frame.tail(120), alerts)
