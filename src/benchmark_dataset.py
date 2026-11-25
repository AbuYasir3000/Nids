"""Load the versioned capture split and keep benchmark metadata out of fitting."""

import csv
import gzip
import hashlib
import io
import json
import re
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from .flow_contract import normalize_flow_labels


DEFAULT_BENCHMARK_MANIFEST = Path(__file__).resolve().parents[1] / "benchmarks" / "cicids2017-v1.json"
_CAPTURE_COLUMN = "SourceFile"
_LABEL_COLUMN = "Label"
_METADATA_COLUMNS = {"Flow ID", "Source IP", "Destination IP", "Timestamp", _LABEL_COLUMN, _CAPTURE_COLUMN}
_EXCLUDED_FEATURE_NAMES = {
    "flowid", "sourceip", "destinationip", "srcip", "dstip", "timestamp",
    "label", "sourcefile",
}


@dataclass(frozen=True)
class BenchmarkSplit:
    features: pd.DataFrame
    labels: pd.Series
    capture_ids: pd.Series


@dataclass(frozen=True)
class BenchmarkDataset:
    dataset_version: str
    dataset_sha256: str
    split_version: str
    manifest_sha256: str
    feature_columns: tuple[str, ...]
    train: BenchmarkSplit
    test: BenchmarkSplit


def _required_text(manifest, key):
    value = manifest.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"The benchmark manifest needs a non-empty {key}.")
    return value


def _unique_names(values, description):
    if not isinstance(values, list) or not values or any(
        not isinstance(name, str) or not name or name.strip() != name for name in values
    ):
        raise ValueError(f"{description} must be a non-empty list of names without surrounding space.")
    if len(set(values)) != len(values):
        raise ValueError(f"{description} contains a duplicate assignment.")
    return tuple(values)


def _feature_key(name):
    return "".join(character for character in name.casefold() if character.isalnum())


def _read_verified_data(path, expected_digest, feature_columns):
    with path.open("rb") as raw:
        digest = hashlib.sha256()
        for block in iter(lambda: raw.read(1024 * 1024), b""):
            digest.update(block)
        if digest.hexdigest() != expected_digest:
            raise ValueError(f"Benchmark dataset SHA-256 mismatch for {path.name}.")

        raw.seek(0)
        contents = gzip.GzipFile(fileobj=raw) if path.suffix == ".gz" else raw
        with io.TextIOWrapper(contents, encoding="utf-8-sig", newline="") as stream:
            header = next(csv.reader(stream, strict=True), [])
            if len(header) != len(set(header)):
                raise ValueError("Benchmark dataset schema contains duplicate CSV columns.")
            required = {*feature_columns, _LABEL_COLUMN, _CAPTURE_COLUMN}
            missing = required - set(header)
            unexpected = set(header) - required - _METADATA_COLUMNS
            if missing or unexpected:
                raise ValueError(
                    f"Benchmark dataset schema mismatch. Missing {sorted(missing)}. "
                    f"Unexpected {sorted(unexpected)}."
                )
            stream.seek(0)
            return pd.read_csv(
                stream,
                low_memory=False,
                usecols=required,
                dtype={_LABEL_COLUMN: "string", _CAPTURE_COLUMN: "string"},
            )


def _make_split(frame, labels, capture_ids, assigned_captures, feature_columns):
    selected = capture_ids.isin(assigned_captures)
    return BenchmarkSplit(
        features=frame.loc[selected, list(feature_columns)].reset_index(drop=True),
        labels=labels.loc[selected].reset_index(drop=True),
        capture_ids=capture_ids.loc[selected].reset_index(drop=True),
    )


def load_benchmark_dataset(manifest_path=DEFAULT_BENCHMARK_MANIFEST) -> BenchmarkDataset:
    """Verify dataset bytes and split captures, then return aligned raw features and labels."""
    manifest_path = Path(manifest_path)
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("Unsupported benchmark manifest schema version.")

    dataset_version = _required_text(manifest, "dataset_version")
    split_version = _required_text(manifest, "split_version")
    dataset_file = _required_text(manifest, "dataset_file")
    dataset_sha256 = _required_text(manifest, "dataset_sha256").casefold()
    if not re.fullmatch(r"[a-f0-9]{64}", dataset_sha256):
        raise ValueError("Benchmark dataset_sha256 must have 64 hexadecimal characters.")

    feature_columns = _unique_names(manifest.get("feature_columns"), "Benchmark feature columns")
    excluded = [name for name in feature_columns if _feature_key(name) in _EXCLUDED_FEATURE_NAMES]
    if excluded:
        raise ValueError(f"Benchmark features include identifiers or label metadata: {excluded}.")

    splits = manifest.get("splits")
    if not isinstance(splits, dict) or set(splits) != {"train", "test"}:
        raise ValueError("The benchmark manifest needs train and test capture lists.")
    train_captures = set(_unique_names(splits["train"], "Train captures"))
    test_captures = set(_unique_names(splits["test"], "Test captures"))
    overlap = train_captures & test_captures
    if overlap:
        raise ValueError(f"Train and test captures overlap: {sorted(overlap)}.")

    frame = _read_verified_data(manifest_path.parent / dataset_file, dataset_sha256, feature_columns)
    capture_ids = frame[_CAPTURE_COLUMN]
    if (capture_ids.isna() | capture_ids.str.strip().eq("")).any():
        raise ValueError("Benchmark dataset contains a row without a capture ID.")
    declared = train_captures | test_captures
    observed = set(capture_ids.unique())
    if observed != declared:
        raise ValueError(
            f"Benchmark capture assignment mismatch. Missing captures {sorted(declared - observed)}. "
            f"Unassigned captures {sorted(observed - declared)}."
        )

    labels = normalize_flow_labels(frame[_LABEL_COLUMN])
    missing_labels = labels.isna()
    if missing_labels.any():
        raise ValueError(
            f"Benchmark dataset has {int(missing_labels.sum()):,} rows with "
            "missing or unknown label markers."
        )

    return BenchmarkDataset(
        dataset_version=dataset_version,
        dataset_sha256=dataset_sha256,
        split_version=split_version,
        manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        feature_columns=feature_columns,
        train=_make_split(frame, labels, capture_ids, train_captures, feature_columns),
        test=_make_split(frame, labels, capture_ids, test_captures, feature_columns),
    )
