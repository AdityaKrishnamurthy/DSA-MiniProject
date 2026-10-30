import pytest

from src.replay import read_replay, replay_snapshot


def test_synthetic_replay_escalates_and_then_freezes_at_end():
    records = read_replay("Synthetic")
    assert len(records) == 120
    assert replay_snapshot(records, 0)[1].empty
    early, _, _ = replay_snapshot(records, 30)
    late, frame, breakdown = replay_snapshot(records, 999)
    assert early["threat_level"] == "NORMAL"
    assert late["threat_level"] == "CRITICAL ATTACK"
    assert late["total_events"] == len(frame) == 120
    assert sum(breakdown["count"]) == late["total_anomalies"]


@pytest.mark.parametrize("name", ["Synthetic", "CIC-IDS2017"])
def test_public_replays_use_source_aliases_and_measured_scores(name):
    records = read_replay(name)
    assert len(records) == 120
    assert all(record["src_ip"].startswith("Source ") for record in records)
    assert all("is_attack_ground_truth" not in record for record in records)
    assert {0, 1} == {record["is_anomaly"] for record in records}
