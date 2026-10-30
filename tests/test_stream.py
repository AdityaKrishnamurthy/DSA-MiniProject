import csv
import json
from threading import Event

import pytest

from src import producer
from src.stream_broker import StreamEventConsumer, StreamEventProducer
from src import stream_broker


@pytest.fixture
def local_channel(monkeypatch, tmp_path):
    path = tmp_path / "channel.jsonl"
    monkeypatch.setenv("SOC_DISABLE_KAFKA", "1")
    monkeypatch.setattr(stream_broker, "_FALLBACK_FILE", path)
    return path


@pytest.fixture
def sample_csv(tmp_path):
    path = tmp_path / "flows.csv"
    path.write_text(
        "timestamp,src_ip,dst_port,protocol,packet_count,byte_count,duration_sec,syn_ratio,attack_type,is_attack_ground_truth\n"
        "2026-01-01T00:00:00,192.0.2.2,443,TCP,3,1024,0.25,0,Benign,0\n"
        "2026-01-01T00:00:01,192.0.2.3,443,TCP,invalid,1024,0.25,0,Benign,0\n"
        "2026-01-01T00:00:02,192.0.2.4,53,UDP,2,2048,0.5,0,Benign,0\n",
        encoding="utf-8",
    )
    return path


def test_producer_emits_json_and_respects_pacing(local_channel, sample_csv, monkeypatch):
    sleeps = []
    monkeypatch.setattr(producer.time, "sleep", sleeps.append)
    producer.run_producer(sample_csv, pacing_delay=0.2, loop=False, verbose=False)
    rows = [json.loads(line) for line in local_channel.read_text().splitlines()]
    assert sleeps == [0.2, 0.2]
    assert len(rows) == 2
    assert set(rows[0]) == {
        "timestamp", "src_ip", "dst_port", "protocol", "packet_count",
        "byte_count", "duration_sec", "syn_ratio", "attack_type", "is_attack_ground_truth",
    }
    assert rows[0]["byte_count"] == 1024
    assert rows[0]["duration_sec"] == 0.25
    assert rows[1]["dst_port"] == 53


def test_producer_starts_at_row_and_honors_limit(local_channel, sample_csv):
    producer.run_producer(sample_csv, pacing_delay=1, start_row=1, max_events=1, verbose=False)
    assert json.loads(local_channel.read_text())["src_ip"] == "192.0.2.4"


def test_producer_stops_while_paused(local_channel, sample_csv):
    stopped = Event()
    stopped.set()
    producer.run_producer(sample_csv, paused=stopped, stop=stopped, verbose=False)
    assert not local_channel.exists()


def test_producer_reports_missing_input(tmp_path):
    with pytest.raises(SystemExit) as error:
        producer.run_producer(tmp_path / "missing.csv")
    assert error.value.code == 1


def test_producer_defaults_optional_labels(local_channel, sample_csv):
    with sample_csv.open(encoding="utf-8") as handle:
        row = next(csv.DictReader(handle))
    row.pop("attack_type")
    row.pop("is_attack_ground_truth")
    with sample_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(row))
        writer.writeheader()
        writer.writerow(row)
    producer.run_producer(sample_csv, max_events=1, verbose=False)
    event = json.loads(local_channel.read_text())
    assert (event["attack_type"], event["is_attack_ground_truth"]) == ("Benign", 0)


def test_local_consumer_reads_new_events_only(local_channel):
    sender = StreamEventProducer()
    sender.send({"sequence": 0})
    receiver = StreamEventConsumer()
    sender.send({"sequence": 1})
    assert receiver.mode == sender.mode == "local"
    assert receiver.poll_events(0) == [{"sequence": 1}]
    assert receiver.poll_events(0) == []


def test_local_consumer_waits_for_complete_lines(local_channel):
    receiver = StreamEventConsumer()
    local_channel.write_bytes(b'{"sequence":')
    assert receiver.poll_events(0) == []
    with local_channel.open("ab") as handle:
        handle.write(b'2}\nnot json\n')
    assert receiver.poll_events(0) == [{"sequence": 2}]


def test_local_consumer_accounts_for_reset_and_trim(local_channel, monkeypatch):
    receiver = StreamEventConsumer()
    sender = StreamEventProducer()
    sender.send({"sequence": 12345})
    assert receiver.poll_events(0) == [{"sequence": 12345}]
    local_channel.write_bytes(b"")
    assert receiver.poll_events(0) == []
    monkeypatch.setattr(stream_broker, "_FALLBACK_TRIM_BYTES", 1)
    sender.send({"sequence": 1})
    assert receiver.poll_events(0) == [{"sequence": 1}]
    assert local_channel.read_bytes() == b""
    sender.send({"sequence": 2})
    assert receiver.poll_events(0) == [{"sequence": 2}]
