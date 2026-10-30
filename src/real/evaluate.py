"""Evaluate Isolation Forest and Random Forest detectors on held-out CIC-IDS2017 flows."""
import argparse
from dataclasses import dataclass
import json
from time import perf_counter
from typing import Callable

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score, precision_score, recall_score

from models.train_model import build_model
from src.config import CICIDS_MODEL_PATH, CICIDS_REPLAY_PATH, FEATURE_COLUMNS
from .dataset import load_captures
from .download import DATA_DIR
from .features import time_split

CONTAMINATIONS = (0.005, 0.01, 0.02, 0.04, 0.06, 0.08, 0.10, 0.15, 0.20)


@dataclass(frozen=True)
class Detector:
    features: tuple[str, ...]
    score: Callable[[np.ndarray], np.ndarray]
    threshold: float
    validation_f1: float


def matrix(frame: pd.DataFrame, features: tuple[str, ...]) -> np.ndarray:
    return frame.loc[:, list(features)].to_numpy(dtype=np.float32)


def attack_mask(frame: pd.DataFrame) -> np.ndarray:
    return frame["family"].ne("Benign").to_numpy()


def choose_threshold(candidates: np.ndarray, scores: np.ndarray, truth: np.ndarray) -> tuple[float, float]:
    validation_f1, threshold = max(
        (float(f1_score(truth, scores >= candidate, zero_division=0)), float(candidate))
        for candidate in candidates
    )
    return threshold, validation_f1


def fit_isolation(train: pd.DataFrame, validation: pd.DataFrame, features: tuple[str, ...]):
    normal = matrix(train.loc[~attack_mask(train)], features)
    model = build_model(contamination="auto").fit(normal)

    def score(rows):
        return -model.score_samples(rows)

    candidates = np.quantile(score(normal), 1 - np.array(CONTAMINATIONS))
    threshold, validation_f1 = choose_threshold(candidates, score(matrix(validation, features)), attack_mask(validation))
    return Detector(features, score, threshold, validation_f1), model


def fit_supervised(train: pd.DataFrame, validation: pd.DataFrame, features: tuple[str, ...]) -> Detector:
    model = RandomForestClassifier(
        n_estimators=100, max_depth=16, min_samples_leaf=5,
        class_weight="balanced_subsample", random_state=42, n_jobs=4,
    ).fit(matrix(train, features), attack_mask(train))

    # Fix the tree accumulation order so equal-score ties are reproducible.
    model.set_params(n_jobs=1)

    def score(rows):
        return model.predict_proba(rows)[:, 1]

    candidates = np.linspace(0.05, 0.95, 19)
    threshold, validation_f1 = choose_threshold(candidates, score(matrix(validation, features)), attack_mask(validation))
    return Detector(features, score, threshold, validation_f1)


def metrics(truth: np.ndarray, scores: np.ndarray, detected: np.ndarray) -> dict:
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(truth, detected, labels=[False, True]).ravel())
    return {
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "false_positive_rate": fp / (tn + fp),
        "precision": float(precision_score(truth, detected, zero_division=0)),
        "recall": float(recall_score(truth, detected, zero_division=0)),
        "f1": float(f1_score(truth, detected, zero_division=0)),
        "pr_auc_average_precision": float(average_precision_score(truth, scores)),
    }


def report_detector(detector: Detector, test: pd.DataFrame) -> dict:
    features = matrix(test, detector.features)
    start = perf_counter()
    scores = detector.score(features)
    score_us_per_flow = (perf_counter() - start) * 1_000_000 / len(test)
    detected = scores >= detector.threshold
    truth = attack_mask(test)
    per_attack = {}
    for attack in sorted(test.loc[truth, "Label"].unique()):
        cohort = ((test["Label"] == attack) | ~truth).to_numpy()
        per_attack[attack] = metrics(truth[cohort], scores[cohort], detected[cohort])
    return {
        "features": list(detector.features),
        "threshold": detector.threshold,
        "validation_f1": detector.validation_f1,
        "test": metrics(truth, scores, detected),
        "per_attack": per_attack,
        "batch_inference_us_per_flow": score_us_per_flow,
    }


def export_replay(test: pd.DataFrame, model, detector: Detector, summary: dict) -> None:
    protocol = test["Protocol"].astype(int)
    replay = test.loc[:, list(FEATURE_COLUMNS)].assign(
        timestamp=test["Timestamp"],
        src_ip=test["Source IP"],
        dst_port=test["Destination Port"].astype(int),
        protocol=protocol.map({6: "TCP", 17: "UDP", 1: "ICMP"}).fillna(protocol.astype(str)),
        attack_type=test["Label"],
        is_attack_ground_truth=attack_mask(test).astype(int),
    )
    replay.to_csv(CICIDS_REPLAY_PATH, index=False)
    joblib.dump({
        "model": model,
        "dataset": "cicids",
        "anomaly_threshold": detector.threshold,
        "metrics": {
            "vec_latency_us": summary["batch_inference_us_per_flow"],
            "full": {
                "recall": summary["test"]["recall"],
                "false_alarm_rate": summary["test"]["false_positive_rate"],
            },
        },
    }, CICIDS_MODEL_PATH)


def evaluate() -> dict:
    captures, cleaning = load_captures()
    splits = time_split(captures)
    del captures
    # Only train and validation enter fitting and threshold selection.
    results = {}
    for name, features in (("isolation_forest_4", splits.core_features), ("isolation_forest_rich", splits.rich_features)):
        print(f"Fitting {name}...", flush=True)
        detector, fitted_model = fit_isolation(splits.train, splits.validation, features)
        results[name] = report_detector(detector, splits.test)
        if name == "isolation_forest_4":
            export_replay(splits.test, fitted_model, detector, results[name])
    print("Fitting random_forest_rich...", flush=True)
    detector = fit_supervised(splits.train, splits.validation, splits.rich_features)
    results["random_forest_rich"] = report_detector(detector, splits.test)
    return {
        "cleaning": cleaning,
        "partitions": {
            name: {
                "rows": len(frame),
                "start": frame["Timestamp"].min().isoformat(),
                "end": frame["Timestamp"].max().isoformat(),
                "families": {key: int(value) for key, value in frame["family"].value_counts().items()},
            }
            for name, frame in (("train", splits.train), ("validation", splits.validation), ("test", splits.test))
        },
        "models": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=str, default=str(DATA_DIR / "evaluation.json"))
    args = parser.parse_args()
    report = evaluate()
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print(json.dumps({name: result["test"] for name, result in report["models"].items()}, indent=2))
