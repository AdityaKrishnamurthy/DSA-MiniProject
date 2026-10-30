from hashlib import sha256
from io import BytesIO
from zipfile import ZipFile

import joblib
import pandas as pd
import pytest

from src.config import FEATURE_COLUMNS
from src.real import download, evaluate
from src.real.dataset import ADDITIONAL_FEATURES, attack_family, load_captures
from src.real.features import time_split


def sample(day, period, attack_label):
    rows = []
    for index in range(20):
        size = index + 1
        rows.append({
            "Timestamp": f"{day}/07/2017 {period}:{index:02d}",
            "Source IP": "192.0.2.1", "Destination Port": 443, "Protocol": 6,
            "Total Fwd Packets": size, "Total Backward Packets": size + 1,
            "Total Length of Fwd Packets": size * 100, "Total Length of Bwd Packets": size * 11,
            "Flow Duration": size * 10_000, "SYN Flag Count": size % 2,
            "Label": "BENIGN" if index < 10 else attack_label,
            **{key: size for key in ADDITIONAL_FEATURES},
        })
    return rows


@pytest.fixture
def capture_dir(tmp_path):
    train = sample(5, "09", "DoS Hulk")
    validation = sample(5, "12", "DoS GoldenEye")
    invalid = {**train[0], "Flow Bytes/s": float("inf")}
    frames = {
        "wednesday": [*train, train[0], invalid, *validation],
        "friday_portscan": sample(7, "01", "PortScan"),
        "friday_ddos": sample(7, "04", "DDoS"),
    }
    for capture, rows in frames.items():
        pd.DataFrame(rows).to_csv(tmp_path / download.CAPTURES[capture], index=False)
    return tmp_path


def test_cic_extracts_only_expected_csvs_with_checksum(tmp_path, monkeypatch):
    payload = BytesIO()
    with ZipFile(payload, "w") as archive:
        for name in download.CAPTURES.values():
            archive.writestr(f"TrafficLabelling/{name}", "CSV fixture")
        archive.writestr("../unexpected.txt", "ignored")
    content = payload.getvalue()
    monkeypatch.setattr(download, "ARCHIVE_SHA256", sha256(content).hexdigest())
    monkeypatch.setattr(download, "urlopen", lambda *_args, **_kwargs: BytesIO(content))
    files = download.download(tmp_path)
    assert {key: path.read_text() for key, path in files.items()} == {
        name: "CSV fixture" for name in download.CAPTURES
    }
    assert list(tmp_path.glob("*.txt")) == []
    with pytest.raises(ValueError, match="checksum mismatch"):
        download.verify_archive(files["wednesday"])


def test_cic_cleaning_maps_times_labels_and_features(capture_dir):
    captures, counts = load_captures(capture_dir)
    splits = time_split(captures)
    assert counts["wednesday"] == {
        "raw": 42, "invalid": 1, "duplicate": 1, "clean": 40,
        "labels": {"BENIGN": 20, "DoS Hulk": 10, "DoS GoldenEye": 10},
    }
    assert (len(splits.train), len(splits.validation), len(splits.test)) == (20, 20, 40)
    assert splits.test["Timestamp"].min().hour == 13
    assert splits.test["Timestamp"].max().hour == 16
    assert set(splits.test.family) == {"Benign", "DoS/DDoS", "PortScan"}
    assert splits.train.iloc[0][FEATURE_COLUMNS].tolist() == [3, 111, 0.01, 1 / 3]
    assert attack_family(pd.Series(["Other label", "Heartbleed"])).tolist() == ["Other Attack", "DoS/DDoS"]


def test_cic_rejects_train_test_timestamp_overlap(capture_dir):
    captures, _ = load_captures(capture_dir)
    captures["friday_ddos"]["Timestamp"] = pd.Timestamp("2017-07-05 09:00:00")
    with pytest.raises(ValueError, match="strictly chronological"):
        time_split(captures)


def test_all_models_score_the_same_test_partition_and_export_replay(capture_dir, monkeypatch):
    monkeypatch.setattr(evaluate, "load_captures", lambda: load_captures(capture_dir))
    replay, artifact = capture_dir / "replay.csv", capture_dir / "model.pkl"
    monkeypatch.setattr(evaluate, "CICIDS_REPLAY_PATH", replay)
    monkeypatch.setattr(evaluate, "CICIDS_MODEL_PATH", artifact)
    report = evaluate.evaluate()
    assert set(report["models"]) == {"isolation_forest_4", "isolation_forest_rich", "random_forest_rich"}
    assert report["partitions"]["test"]["rows"] == 40
    for model in report["models"].values():
        assert set(model["per_attack"]) == {"DDoS", "PortScan"}
        assert sum(map(sum, model["test"]["confusion_matrix"])) == 40
    assert len(pd.read_csv(replay)) == 40
    assert joblib.load(artifact)["anomaly_threshold"] == report["models"]["isolation_forest_4"]["threshold"]
