from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

from src import database


def test_wal_mode_and_initial_metrics(tmp_path):
    path = tmp_path / "test.db"
    database.init_db(path)
    with closing(database.get_db_connection(path)) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    database.init_db(path)
    assert database.get_latest_metrics(path)["total_events"] == 0
    assert database.get_recent_readings(db_path=path).empty


def test_batch_stores_readings_metrics_and_attack_breakdown(tmp_path):
    path = tmp_path / "test.db"
    database.init_db(path)
    database.persist_batch([
        {"timestamp": "2026-01-01", "is_anomaly": 1, "attack_type": "DDoS_Volumetric"},
        {"timestamp": "2026-01-02"},
    ], {"total_events": 2, "total_anomalies": 1}, path)
    assert database.get_latest_metrics(path)["total_events"] == 2
    assert database.get_recent_readings(2, path)["timestamp"].tolist() == ["2026-01-01", "2026-01-02"]
    assert database.get_attack_breakdown(path).to_dict("records") == [{"attack_type": "DDoS_Volumetric", "count": 1}]


def test_reader_and_writer_can_overlap(tmp_path):
    path = tmp_path / "test.db"
    database.init_db(path)
    starting = Barrier(2, timeout=5)

    def write():
        starting.wait()
        for number in range(1, 21):
            database.persist_batch([{"timestamp": str(number)}], {"total_events": number}, path)

    def read():
        starting.wait()
        return [database.get_latest_metrics(path)["total_events"] for _ in range(20)]

    with ThreadPoolExecutor(max_workers=2) as pool:
        writer = pool.submit(write)
        reader = pool.submit(read)
        writer.result(timeout=10)
        observed = reader.result(timeout=10)
    assert observed == sorted(observed)
    assert database.get_latest_metrics(path)["total_events"] == 20
    assert len(database.get_recent_readings(20, path)) == 20


def test_reset_clears_state_and_advances_epoch(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    monkeypatch.setattr(database.os.path, "exists", lambda _: False)
    database.init_db(path)
    database.insert_reading({"timestamp": "2026-01-01"}, path)
    database.update_metrics({"peak_kbps": 20, "total_events": 1, "threat_level": "SUSPICIOUS"}, path)
    epoch = database.get_reset_epoch(path)
    database.reset_db(path)
    assert database.get_reset_epoch(path) == epoch + 1
    metrics = database.get_latest_metrics(path)
    assert (metrics["peak_kbps"], metrics["total_events"], metrics["threat_level"]) == (0, 0, "NORMAL")
    assert database.get_recent_readings(db_path=path).empty
