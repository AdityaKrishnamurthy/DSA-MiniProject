from types import SimpleNamespace

import joblib
import numpy as np
import pandas as pd
import pytest

from src import processor
from src.config import DATASET_PATH, FEATURE_COLUMNS, MODEL_PATH


@pytest.mark.parametrize(("record", "label"), [
    ({"byte_count": 200 * 1024}, "DDoS_Volumetric"),
    ({"packet_count": 50, "syn_ratio": 0.8}, "SYN_Flood"),
    ({"packet_count": 10, "syn_ratio": 0.8}, "Port_Scan"),
    ({"packet_count": 49, "syn_ratio": 0.8}, "Unclassified Anomaly"),
    ({"packet_count": 50, "syn_ratio": 0.79}, "Unclassified Anomaly"),
    ({}, "Unclassified Anomaly"),
])
def test_flow_classification_uses_observed_features(record, label):
    assert processor.classify_flow({**record, "attack_type": "unused"}) == label


def test_model_pipeline_applies_log_and_scores_known_recordings():
    model = joblib.load(MODEL_PATH)["model"]
    flows = pd.read_csv(DATASET_PATH)
    benign = flows[flows["is_attack_ground_truth"] == 0].iloc[0]
    anomaly = flows[flows["attack_type"] == "DDoS_Volumetric"].iloc[0]
    matrix = pd.DataFrame([benign, anomaly])[FEATURE_COLUMNS].to_numpy(dtype=float)
    np.testing.assert_allclose(model.steps[0][1].transform(matrix), np.log1p(matrix))
    assert model.predict(matrix).tolist() == [1, -1]


def test_processor_rolls_window_and_stops_at_requested_count(monkeypatch):
    records = [{"byte_count": n * 1024} for n in range(1, 34)]
    scores = np.ones(len(records))
    scores[[0, 1, 28, 29, 30, 31]] = -1
    model = SimpleNamespace(decision_function=lambda _: scores)
    closed = []
    receiver = SimpleNamespace(
        mode="local", poll_events=lambda **_: records, close=lambda: closed.append(True),
    )
    writes = []
    monkeypatch.setattr(processor.joblib, "load", lambda _: {"model": model})
    monkeypatch.setattr(processor, "init_db", lambda: None)
    monkeypatch.setattr(processor, "get_reset_epoch", lambda: 0)
    monkeypatch.setattr(processor, "StreamEventConsumer", lambda: receiver)
    monkeypatch.setattr(processor, "persist_batch", lambda batch, metrics: writes.append((batch, metrics)))
    processor.run_processor(max_events=32)
    assert closed == [True]
    [(batch, snapshot)] = writes
    assert len(batch) == snapshot["total_events"] == 32
    assert batch[0]["rolling_avg_kbps"] == 1
    assert batch[29]["rolling_avg_kbps"] == 15.5
    assert batch[31]["rolling_avg_kbps"] == 17.5
    assert snapshot["peak_kbps"] == 32
    assert snapshot["total_anomalies"] == 6
    assert snapshot["recent_anomaly_rate"] == 13.3
    assert snapshot["threat_level"] == "SUSPICIOUS"


def test_processor_reset_discards_peak_and_rolling_history(monkeypatch):
    polls = iter([[], [{"byte_count": 200 * 1024}], [{"byte_count": 1024}]])
    epochs = iter([0, 0, 1])
    model = SimpleNamespace(decision_function=lambda _: [1])
    receiver = SimpleNamespace(mode="local", poll_events=lambda **_: next(polls), close=lambda: None)
    snapshots = []
    monkeypatch.setattr(processor.time, "sleep", lambda _: None)
    monkeypatch.setattr(processor.joblib, "load", lambda _: {"model": model})
    monkeypatch.setattr(processor, "init_db", lambda: None)
    monkeypatch.setattr(processor, "get_reset_epoch", lambda: next(epochs))
    monkeypatch.setattr(processor, "StreamEventConsumer", lambda: receiver)
    monkeypatch.setattr(processor, "persist_batch", lambda _, metrics: snapshots.append(metrics))
    # Bound the mock after the reset, when the processor counter naturally restarts.
    with pytest.raises(StopIteration):
        processor.run_processor()
    assert [entry["total_events"] for entry in snapshots] == [1, 1]
    assert [entry["peak_kbps"] for entry in snapshots] == [200, 1]
    assert [entry["rolling_avg_kbps"] for entry in snapshots] == [200, 1]
