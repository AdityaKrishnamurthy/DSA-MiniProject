"""Map live features and separate training, validation, and held-out captures."""
from dataclasses import dataclass

import pandas as pd

from src.config import FEATURE_COLUMNS
from .dataset import ADDITIONAL_FEATURES

# Between the Wednesday Hulk and GoldenEye runs. Friday is held out in full.
VALIDATION_START = pd.Timestamp("2017-07-05 11:08:00")


@dataclass(frozen=True)
class RealSplits:
    train: pd.DataFrame
    validation: pd.DataFrame
    test: pd.DataFrame
    core_features: tuple[str, ...]
    rich_features: tuple[str, ...]


def map_features(frame: pd.DataFrame) -> pd.DataFrame:
    packets = frame["Total Fwd Packets"] + frame["Total Backward Packets"]
    return frame.assign(
        packet_count=packets,
        byte_count=frame["Total Length of Fwd Packets"] + frame["Total Length of Bwd Packets"],
        duration_sec=frame["Flow Duration"] / 1_000_000,
        syn_ratio=(frame["SYN Flag Count"] / packets).clip(upper=1),
    )


def time_split(captures: dict[str, pd.DataFrame]) -> RealSplits:
    wednesday = map_features(captures["wednesday"])
    train = wednesday.loc[wednesday["Timestamp"] < VALIDATION_START].copy()
    validation = wednesday.loc[wednesday["Timestamp"] >= VALIDATION_START].copy()
    test = map_features(pd.concat(
        [captures["friday_portscan"], captures["friday_ddos"]],
        ignore_index=True,
    ).sort_values("Timestamp", kind="stable"))
    if not train["Timestamp"].max() < validation["Timestamp"].min() <= validation["Timestamp"].max() < test["Timestamp"].min():
        raise ValueError("Train, validation, and test must be nonempty and strictly chronological.")
    for name, frame in (("train", train), ("validation", validation), ("test", test)):
        if frame["family"].eq("Benign").nunique() != 2:
            raise ValueError(f"The {name} partition must contain benign and attack-labelled flows.")

    training_columns = [*FEATURE_COLUMNS, *ADDITIONAL_FEATURES]
    varying = train[training_columns].nunique().gt(1)
    if not varying[list(FEATURE_COLUMNS)].all():
        raise ValueError("The original model's four features must all vary in training.")
    rich = tuple(feature for feature in training_columns if varying[feature])
    return RealSplits(train, validation, test, tuple(FEATURE_COLUMNS), rich)
