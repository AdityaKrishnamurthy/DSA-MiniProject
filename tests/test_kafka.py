import os
from time import monotonic, sleep
from uuid import uuid4

import pytest

from src.config import KAFKA_BOOTSTRAP_SERVERS
from src.stream_broker import StreamEventConsumer, StreamEventProducer, is_kafka_online


@pytest.mark.kafka
def test_kafka_round_trip_starts_at_latest_offset():
    required = os.getenv("KAFKA_REQUIRED") == "1"
    deadline = monotonic() + (45 if required else 0)
    while not is_kafka_online(KAFKA_BOOTSTRAP_SERVERS):
        if monotonic() >= deadline:
            if required:
                pytest.fail("Required Kafka broker did not become reachable.")
            pytest.skip("Kafka broker is unavailable.")
        sleep(0.5)

    topic = f"phase1-test-{uuid4().hex}"
    producer = StreamEventProducer(topic=topic)
    consumer = None
    try:
        assert producer.mode == "kafka"
        assert producer.send({"sequence": 0})
        producer.flush()
        consumer = StreamEventConsumer(topic=topic)
        assert consumer.mode == "kafka"
        for number in (1, 2):
            assert producer.send({"sequence": number})
        producer.flush()

        received = []
        deadline = monotonic() + 10
        while len(received) < 2 and monotonic() < deadline:
            received.extend(consumer.poll_events(timeout_ms=500))

        assert consumer.mode == "kafka"
        assert received == [{"sequence": 1}, {"sequence": 2}]
        assert consumer.poll_events(timeout_ms=100) == []
    finally:
        if consumer is not None:
            consumer.close()
        producer.close()
