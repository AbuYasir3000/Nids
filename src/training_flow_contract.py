"""Normalize qualified CIC CSVs into the shared research flow feature contract."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import io
from itertools import chain, islice
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

import numpy as np
import pandas as pd

from .flow_contract import normalize_flow_labels, parse_flow_timestamps


CONTRACT_PATH = Path(__file__).resolve().parents[1] / "benchmarks" / "shared-flow-contract-v1.json"
CONTRACT_BYTES = CONTRACT_PATH.read_bytes()
CONTRACT = json.loads(CONTRACT_BYTES)
FEATURE_COLUMNS = tuple(field["name"] for field in CONTRACT["features"])
MEASURED_FEATURES = FEATURE_COLUMNS[:5]
SOURCE_ADAPTERS = CONTRACT["source_adapters"]
OUTPUT_COLUMNS = (
    "dataset_id", "capture_id", "capture_group", "source_row", "source_timestamp",
    "timestamp_local", "timestamp_utc", "raw_label", "label", "target", *FEATURE_COLUMNS,
)
_REQUIRED_METADATA = {"protocol": ("Protocol",), "raw_label": ("Label",)}
_OPTIONAL_METADATA = {
    "source_timestamp": ("Timestamp",),
    "source_ip": ("Source IP", "Src IP"),
    "destination_ip": ("Destination IP", "Dst IP"),
}
_OFFSET_END = re.compile(r"(?:Z|UTC|GMT|[+-][0-9]{2}(?::?[0-9]{2})?)$", re.IGNORECASE)
_LEGACY_BYTES = re.compile(r"[\udc80-\udcff]")
_KNOWN_PLACEHOLDERS = {"needmanuallabel", "unmapped", "background", "suspicious"}


def _headers(header):
    choices = {
        name: tuple({adapter["input_features"][name] for adapter in SOURCE_ADAPTERS.values()})
        for name in MEASURED_FEATURES
    }
    lower_header = [field.strip().casefold() for field in header]
    positions = {}
    for name, aliases in {**choices, **_REQUIRED_METADATA, **_OPTIONAL_METADATA}.items():
        keys = {alias.casefold() for alias in aliases}
        matches = [index for index, field in enumerate(lower_header) if field in keys]
        if len(matches) > 1:
            raise ValueError(f"The header has multiple columns for {name!r}.")
        if not matches and name not in _OPTIONAL_METADATA:
            raise ValueError(f"The header is missing {name!r}.")
        positions[name] = matches[0] if matches else None
    return positions, lower_header


def _decode_source_text(value):
    if _LEGACY_BYTES.search(value):
        value = value.encode("utf-8", "surrogateescape").decode("cp1252", errors="replace")
    return value.strip()


def _measurement_checks(frame):
    quantities = frame[list(MEASURED_FEATURES)].apply(pd.to_numeric, errors="coerce").astype("float64")
    valid_fields = np.isfinite(quantities) & quantities.ge(0) & quantities.lt(2**53) & quantities.mod(1).eq(0)
    forward, backward = quantities["forward_packets"], quantities["backward_packets"]
    forward_bytes, backward_bytes = quantities["forward_payload_bytes"], quantities["backward_payload_bytes"]
    inconsistent = (forward + backward).eq(0) | (forward.eq(0) & forward_bytes.gt(0)) | (
        backward.eq(0) & backward_bytes.gt(0)
    )
    return quantities, valid_fields, inconsistent


def _measurement_features(quantities):
    result = quantities.astype("int64")
    seconds = result["flow_duration_us"].where(result["flow_duration_us"].gt(0)) / 1_000_000
    result["packets_per_second"] = (result["forward_packets"] + result["backward_packets"]) / seconds
    result["payload_bytes_per_second"] = (result["forward_payload_bytes"] + result["backward_payload_bytes"]) / seconds
    return result


def _normalize(frame, label_map):
    raw_labels = frame["raw_label"].map(_decode_source_text)
    labels = normalize_flow_labels(raw_labels).str.casefold()
    normalized_labels = labels.map(label_map)
    protocol = pd.to_numeric(frame["protocol"], errors="coerce")
    has_ipv6 = frame["source_ip"].str.contains(":", regex=False) | frame["destination_ip"].str.contains(":", regex=False)

    quantities, valid_fields, inconsistent = _measurement_checks(frame)
    reasons = pd.Series(np.select(
        [labels.isna() | labels.isin(_KNOWN_PLACEHOLDERS), normalized_labels.isna(),
         ~protocol.isin(CONTRACT["required_protocol_numbers"]), has_ipv6, ~valid_fields.all(axis=1), inconsistent],
        ["missing_label", "unmapped_label", "unsupported_protocol", "unsupported_address_family",
         "invalid_features", "inconsistent_counters"],
        default="",
    ), index=frame.index)
    accepted = reasons.eq("")
    result = _measurement_features(quantities.loc[accepted])
    result["raw_label"] = raw_labels[accepted]
    result["label"] = normalized_labels[accepted]
    result["target"] = result["label"].ne("BENIGN").astype("int8")
    return result, reasons, raw_labels, valid_fields


def _normalize_timestamps(result, frame, include_output):
    raw = frame.loc[result.index, "source_timestamp"].map(_decode_source_text)
    parsed = parse_flow_timestamps(raw)
    has_offset = raw.str.contains(_OFFSET_END)
    utc = parsed.where(has_offset)
    local = parsed.where(~has_offset).dt.tz_localize(None)
    counts = {"source_local": int(local.notna().sum()), "explicit_utc": int(utc.notna().sum()),
              "missing": int(raw.eq("").sum()), "unparseable": int((parsed.isna() & raw.ne("")).sum())}
    if include_output:
        result["source_timestamp"] = raw
        result["timestamp_local"] = local.map(lambda value: value.isoformat() if pd.notna(value) else "")
        result["timestamp_utc"] = utc.map(lambda value: value.isoformat() if pd.notna(value) else "")
    return counts, local


def analyze_source(path, source_id, *, chunk_size=50_000, output=None, accepted_batch=None, expected_sha256=None):
    """Audit a known source CSV in bounded batches and optionally stream eligible rows."""
    path = Path(path)
    if source_id not in SOURCE_ADAPTERS:
        raise ValueError(f"Unknown training source {source_id!r}.")
    adapter = SOURCE_ADAPTERS[source_id]
    if adapter["input_duration_unit"] != "microseconds":
        raise ValueError(f"Unsupported duration unit for {source_id}.")
    day = adapter["recordings"].get(path.name)
    if day is None:
        raise ValueError(f"{path.name!r} lacks a documented capture identity for {source_id}.")
    if not 1 <= chunk_size <= 250_000:
        raise ValueError("Chunk size must be between 1 and 250,000 rows.")
    group_id = f"{adapter['recording_family']}/{day}"
    recording_date = pd.Timestamp(day)
    label_map = {label.casefold(): mapped for label, mapped in adapter["label_map"].items()}
    accepted_labels, input_labels, excluded_fields, times = Counter(), Counter(), Counter(), Counter()
    exclusions = defaultdict(Counter)

    with path.open("rb") as raw:
        start = os.fstat(raw.fileno())
        digest = hashlib.file_digest(raw, "sha256").hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError(f"Source fingerprint mismatch for {path.name!r}.")
        raw.seek(0)
        with io.TextIOWrapper(raw, encoding="utf-8-sig", errors="surrogateescape", newline="") as stream:
            reader = csv.reader(stream, strict=True)
            header = next(reader, [])
            positions, lower_header = _headers(header)
            header_bytes = json.dumps(lower_header, separators=(",", ":")).encode("ascii")
            label_index = positions["raw_label"]
            source_rows = enumerate(reader, start=1)
            if output is not None:
                csv.writer(output, lineterminator="\n").writerow(OUTPUT_COLUMNS)

            for first_record in source_rows:
                batch = chain((first_record,), islice(source_rows, chunk_size - 1))
                selected, ordinals = [], []
                native_rows = {}
                for ordinal, row in batch:
                    if len(row) != len(header):
                        exclusions["malformed_row"]["<unavailable>"] += 1
                        continue
                    label = row[label_index].strip()
                    if label.casefold() == "label" and all(
                        cell.strip().casefold() == field for cell, field in zip(row, lower_header)
                    ):
                        exclusions["repeated_header"]["Label"] += 1
                        continue
                    selected.append([row[index] if index is not None else "" for index in positions.values()])
                    ordinals.append(ordinal)
                    if accepted_batch is not None:
                        native_rows[ordinal] = row
                if not selected:
                    continue

                # Keep legacy undecoded bytes representable until the textual fields are repaired.
                frame = pd.DataFrame(
                    selected, columns=positions, index=ordinals, dtype=pd.StringDtype(storage="python"),
                )
                result, reasons, labels, valid_fields = _normalize(frame, label_map)
                input_labels.update(labels.value_counts().to_dict())
                accepted_labels.update(result["label"].value_counts().to_dict())
                excluded_fields.update((~valid_fields.loc[reasons.eq("invalid_features")]).sum().to_dict())
                for (reason, label), count in labels.loc[reasons.ne("")].groupby(
                    [reasons.loc[reasons.ne("")], labels.loc[reasons.ne("")]], sort=False
                ).size().items():
                    exclusions[reason][label] += int(count)
                if result.empty:
                    continue

                counts, local = _normalize_timestamps(result, frame, output is not None or accepted_batch is not None)
                times.update(counts)
                times["local_date_differs_from_recording_day"] += int(
                    (local.notna() & local.dt.normalize().ne(recording_date)).sum()
                )
                if output is not None or accepted_batch is not None:
                    result["dataset_id"] = source_id
                    result["capture_id"] = path.name
                    result["capture_group"] = group_id
                    result["source_row"] = result.index
                    if output is not None:
                        result.to_csv(output, columns=OUTPUT_COLUMNS, header=False, index=False, lineterminator="\n")
                    if accepted_batch is not None:
                        # The Phase 16 audit keys identical native schemas and CSV cells, leaving labels out.
                        native_keys = []
                        for ordinal in result.index:
                            row = native_rows[ordinal]
                            cells = json.dumps(row[:label_index] + row[label_index + 1:], separators=(",", ":"))
                            native_keys.append(hashlib.sha256(header_bytes + b"\0" + cells.encode("ascii")).digest())
                        accepted_batch(result.loc[:, list(OUTPUT_COLUMNS)], native_keys)

            end = os.fstat(raw.fileno())
            if (start.st_size, start.st_mtime_ns, start.st_ctime_ns) != (end.st_size, end.st_mtime_ns, end.st_ctime_ns):
                raise ValueError("The source file changed during qualification.")

    excluded_counts = {reason: int(counts.total()) for reason, counts in exclusions.items()}
    accepted_count = int(accepted_labels.total())
    return {
        "contract_version": CONTRACT["version"],
        "contract_sha256": hashlib.sha256(CONTRACT_BYTES).hexdigest(),
        "feature_columns": list(FEATURE_COLUMNS),
        "source": {"dataset_id": source_id, "capture_id": path.name, "capture_group": group_id,
                   "size_bytes": start.st_size, "sha256": digest,
                   "has_both_endpoint_columns": all(positions[field] is not None for field in ("source_ip", "destination_ip"))},
        "rows_seen": accepted_count + sum(excluded_counts.values()),
        "accepted_rows": accepted_count,
        "accepted_by_label": {label: int(count) for label, count in accepted_labels.items()},
        "input_by_raw_label": {label: int(count) for label, count in input_labels.items()},
        "excluded_by_reason": excluded_counts,
        "excluded_by_reason_and_raw_label": {reason: dict(counts) for reason, counts in exclusions.items()},
        "invalid_feature_counts": {field: int(count) for field, count in excluded_fields.items() if count},
        "accepted_timestamp_coverage": dict(times),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", choices=SOURCE_ADAPTERS, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output-csv", type=Path, help="write eligible rows to a new CSV")
    parser.add_argument("--chunk-size", type=int, default=50_000)
    options = parser.parse_args(argv)
    try:
        if options.output_csv is None:
            report = analyze_source(options.input, options.source, chunk_size=options.chunk_size)
        else:
            with NamedTemporaryFile(mode="w", encoding="utf-8", newline="", delete=False,
                                    dir=options.output_csv.parent) as staged:
                staged_path = Path(staged.name)
                try:
                    report = analyze_source(options.input, options.source, chunk_size=options.chunk_size, output=staged)
                    staged.flush()
                    os.link(staged_path, options.output_csv)
                finally:
                    staged_path.unlink()
    except (OSError, csv.Error, ValueError) as error:
        parser.exit(1, f"Training source qualification failed: {error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
