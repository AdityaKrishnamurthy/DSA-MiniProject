# Tests, offsets, and CI

The unit tests drive the actual CSV producer, fallback broker, model artifact, processor, and SQLite store. They use temporary files and replace pacing delays with a controllable test clock. The model artifact includes its `log1p` transform, so prediction receives the original numeric features. A sliding window keeps only the latest 30 events, while the session peak and cumulative anomaly counts track the run.

The integration test publishes a record before starting a consumer and two afterward. Both the Kafka consumer and local fallback start at the current end of the stream. SQLite WAL lets a reader query a committed snapshot concurrently with the writer.

The local Kafka-backed suite passed 22 tests and covered 387 of 451 source statements. The broker-free check after lint fixes passed 21 tests, skipped the Kafka integration, and covered 343 of 451 statements. GitHub Actions requires a broker and at least 70% statement coverage.

## Interview questions

1. How would you test five events per second without making the suite wait?
2. What happens if a message arrives before the consumer establishes its initial offset?
3. How do the 30-event rolling average and the session peak behave after a reset?
4. Why should the stored model contain the same feature transform used for training?
5. What does statement coverage tell you about correctness, and what does it leave untested?
