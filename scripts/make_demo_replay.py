"""Regenerate the public sample from original synthetic and held-out captured flows."""
import json

import joblib
import pandas as pd

from src.config import CICIDS_MODEL_PATH, CICIDS_REPLAY_PATH, DATASET_PATH, FEATURE_COLUMNS, MODEL_PATH
from src.processor import classify_flow
from src.replay import REPLAY_DIR, REPLAY_FILES


def make_sample(path: str, model_path: str, capture: bool) -> list[dict]:
    frame = pd.read_csv(path)
    if capture:
        attack_start = frame.index[frame["attack_type"].eq("DDoS")][0]
        sample = frame.iloc[attack_start - 30:attack_start + 90]
    else:
        sample = frame.iloc[570:690]

    artifact = joblib.load(model_path)
    matrix = sample[FEATURE_COLUMNS].to_numpy(dtype=float)
    threshold = artifact.get("anomaly_threshold")
    model = artifact["model"]
    scores = model.decision_function(matrix) if threshold is None else model.score_samples(matrix) + threshold
    sources = {}
    public = []
    for row, score in zip(sample.to_dict("records"), scores, strict=True):
        source = sources.setdefault(row["src_ip"], f"Source {len(sources) + 1}")
        flagged = score <= 0 if capture else score < 0
        duration = row["duration_sec"] if capture else 1
        rate = round(row["byte_count"] / (1024 * duration), 2) if duration > 0 else 0
        label = ("Unclassified Anomaly" if capture else classify_flow(row)) if flagged else "Benign"
        public.append({
            "timestamp": row["timestamp"],
            "src_ip": source,
            "dst_port": row["dst_port"],
            "throughput_kbps": rate,
            "is_anomaly": int(flagged),
            "attack_type": label,
            "anomaly_score": round(float(score), 4),
        })
    return public


if __name__ == "__main__":
    REPLAY_DIR.mkdir(parents=True, exist_ok=True)
    for name, inputs in {
        "Synthetic": (DATASET_PATH, MODEL_PATH, False),
        "CIC-IDS2017": (CICIDS_REPLAY_PATH, CICIDS_MODEL_PATH, True),
    }.items():
        out = REPLAY_DIR / REPLAY_FILES[name]
        sample = make_sample(*inputs)
        out.write_text(json.dumps(sample, separators=(",", ":")) + "\n", encoding="utf-8")
        print(f"{name}: {len(sample)} recorded flows, {out.stat().st_size} bytes")
