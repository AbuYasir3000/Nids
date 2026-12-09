"""Build the pinned, recording-separated Phase 16 research corpus."""

import argparse
from collections import Counter
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory

from .training_flow_contract import (
    CONTRACT_BYTES, FEATURE_COLUMNS, MEASURED_FEATURES, OUTPUT_COLUMNS, analyze_source,
)


BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"
DEFAULT_PLAN = BENCHMARKS / "training-corpus-v1.json"
PARTITIONS = ("train", "calibration", "development_test")
TARGET_NAMES = ("benign", "attack")


def _pinned_json(path, expected, description):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"{description} fingerprint mismatch.")
    return json.loads(data)


def _qualification(plan):
    return _pinned_json(BENCHMARKS / "shared-flow-contract-v1.reference.json",
                        plan["qualification_sha256"], "Qualification")["reports"]


def _groups(plan):
    return {group: partition for partition, groups in plan["assignments"].items() for group in groups}


def load_plan(plan_path=DEFAULT_PLAN):
    """Validate budget, source lineage and whole-group split assignments."""
    return _validate_plan(json.loads(Path(plan_path).read_bytes()))


def _validate_plan(plan):
    if plan.get("schema_version") != 1:
        raise ValueError("Unsupported training corpus plan schema.")
    if hashlib.sha256(CONTRACT_BYTES).hexdigest() != plan["contract_sha256"]:
        raise ValueError("Shared contract fingerprint mismatch.")
    inventory = _pinned_json(BENCHMARKS / "dataset-inventory-v1.json", plan["inventory_sha256"], "Inventory")
    receipts = _qualification(plan)
    sealed = sorted({family for entry in inventory["datasets"] if entry["role"] == "reserved_test"
                     for family in entry["recording_families"]})
    if sorted(plan["sealed_recording_families"]) != sealed:
        raise ValueError("The sealed recording families must match the dataset inventory.")

    assignments = plan["assignments"]
    if set(assignments) != set(PARTITIONS) or any(not groups for groups in assignments.values()):
        raise ValueError("Specify nonempty train, calibration and development_test recording groups.")
    groups = _groups(plan)
    if len(groups) != sum(map(len, assignments.values())):
        raise ValueError("A duplicate recording group assignment crosses or repeats a partition.")
    if {group.split("/", 1)[0] for group in groups} & set(sealed):
        raise ValueError("Sealed recording families are outside the development corpus.")
    if set(groups) != {report["source"]["capture_group"] for report in receipts}:
        raise ValueError("Assign every qualified recording group exactly once.")
    allowed = {source["id"]: set(source["recording_families"]) for source in inventory["datasets"]
               if source["role"] == "development"}
    identities, digests, train_sources = set(), set(), set()
    for report in receipts:
        source = report["source"]
        dataset = source["dataset_id"]
        group = source["capture_group"]
        asset = (dataset, source["capture_id"])
        if group.split("/", 1)[0] not in allowed.get(dataset, ()) or report["contract_sha256"] != plan["contract_sha256"]:
            raise ValueError(f"Unqualified development source {asset!r}.")
        if asset in identities or source["sha256"] in digests:
            raise ValueError(f"A duplicate source artifact was listed for {asset!r}.")
        identities.add(asset)
        digests.add(source["sha256"])
        if groups[group] == "train":
            train_sources.add(dataset)

    quotas = plan["training_quotas"]
    priority = plan["training_source_priority"]
    if set(priority) != train_sources or len(priority) != len(train_sources) or set(quotas) != train_sources:
        raise ValueError("Set one training priority and quota per source assigned to train.")
    if any(set(quota) != set(TARGET_NAMES) or any(type(n) is not int or n <= 0 for n in quota.values())
           for quota in quotas.values()):
        raise ValueError("Each training source needs positive integer benign and attack quotas.")
    target = inventory["baseline"]["target"]
    budget = sum(sum(quota.values()) for quota in quotas.values())
    if not target["min_training_rows"] <= budget <= target["max_training_rows"]:
        raise ValueError("The planned quotas fall outside the inventory's 5–6× training budget.")
    if not isinstance(plan["selection_seed"], str) or not plan["selection_seed"].strip():
        raise ValueError("The training plan needs a deterministic selection seed.")
    return plan


def _initialize(db):
    db.executescript("""
        PRAGMA journal_mode=OFF;
        PRAGMA synchronous=OFF;
        PRAGMA temp_store=FILE;
        CREATE TABLE records (
            row_id INTEGER PRIMARY KEY, partition TEXT NOT NULL, dataset TEXT NOT NULL,
            label TEXT NOT NULL, target INTEGER NOT NULL, vector BLOB NOT NULL,
            native BLOB NOT NULL, rank BLOB NOT NULL, csv_row TEXT NOT NULL
        );
    """)


_FEATURE_START = len(OUTPUT_COLUMNS) - len(FEATURE_COLUMNS)
_POSITION_LABEL = OUTPUT_COLUMNS.index("label")
_POSITION_TARGET = OUTPUT_COLUMNS.index("target")
_VECTOR = struct.Struct(">5Q")


def _stream_into_index(db, raw_dir, reports, plan, chunk_size):
    groups = _groups(plan)
    priority = {source: index for index, source in enumerate(plan["training_source_priority"])}
    seed = plan["selection_seed"].encode("utf-8") + b"\0"
    reports = sorted(reports, key=lambda item: (
        priority.get(item["source"]["dataset_id"], len(priority)), item["source"]["dataset_id"],
        item["source"]["capture_group"], item["source"]["capture_id"],
    ))

    for reference in reports:
        source = reference["source"]
        dataset = source["dataset_id"]
        partition = groups[source["capture_group"]]
        location = raw_dir / source["capture_id"]
        if dataset == "cse-cic-ids2018-aws-flow-csv":
            location = raw_dir / "cse-cic-ids2018" / source["capture_id"]

        def write_batch(rows, native_keys):
            buffer = io.StringIO(newline="")
            writer = csv.writer(buffer, lineterminator="\n")

            def records():
                for row, native in zip(rows.itertuples(index=False, name=None), native_keys, strict=True):
                    vector = _VECTOR.pack(*row[_FEATURE_START:_FEATURE_START + len(MEASURED_FEATURES)])
                    label = row[_POSITION_LABEL]
                    rank = hashlib.sha256(seed + vector + label.encode("utf-8")).digest() if partition == "train" else b""
                    # The adapter's derived rates are nullable. Keep the same CSV representation in every split.
                    serialized = (*row[:-2], *("" if math.isnan(value) else value for value in row[-2:]))
                    buffer.seek(0)
                    buffer.truncate()
                    writer.writerow(serialized)
                    yield partition, dataset, label, row[_POSITION_TARGET], vector, native, rank, buffer.getvalue()

            with db:
                db.executemany(
                    "INSERT INTO records(partition, dataset, label, target, vector, native, rank, csv_row) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", records(),
                )

        observed = analyze_source(location, dataset, chunk_size=chunk_size, accepted_batch=write_batch,
                                  expected_sha256=source["sha256"])
        if observed != reference:
            raise ValueError(f"Phase 15 qualification changed for {source['capture_id']!r}.")
    return [report["source"] for report in reports]


def _counts(db, table_join, partition):
    grouped = {}
    for dataset, label, count in db.execute(f"""
        SELECT dataset, label, COUNT(*) FROM records {table_join}
        WHERE partition = ? GROUP BY dataset, label ORDER BY dataset, label
    """, (partition,)):
        grouped.setdefault(dataset, {})[label] = count
    return grouped


def _select_rows(db, plan):
    db.executescript("""
        CREATE INDEX native_records ON records(native, partition, label);
        CREATE TABLE native_collisions AS
          SELECT native, COUNT(*) AS row_count, COUNT(DISTINCT label) AS label_count,
                 MIN(partition) AS first_partition, MAX(partition) AS last_partition
          FROM records GROUP BY native HAVING COUNT(*) > 1;
        CREATE UNIQUE INDEX collision_key ON native_collisions(native);
    """)
    if db.execute(
        "SELECT 1 FROM native_collisions WHERE first_partition != last_partition LIMIT 1"
    ).fetchone():
        raise ValueError("Exact native record overlap across partitions. Resolve the source lineage before building.")

    native_audit = {}
    for partition in PARTITIONS:
        copies, conflicts = db.execute("""
            SELECT COALESCE(SUM(CASE WHEN label_count = 1 THEN row_count - 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN label_count > 1 THEN row_count ELSE 0 END), 0)
            FROM native_collisions WHERE first_partition = ?
        """, (partition,)).fetchone()
        native_audit[partition] = {"repeated_same_label_rows": copies, "conflicting_native_rows": conflicts}
        if partition != "train" and conflicts:
            raise ValueError(f"The {partition} partition contains ambiguous native ground truth.")

    db.executescript("""
        CREATE INDEX training_vectors ON records(vector, label) WHERE partition = 'train';
        CREATE TABLE candidates (row_id INTEGER PRIMARY KEY);
        INSERT INTO candidates
          SELECT MIN(r.row_id) FROM records AS r
          LEFT JOIN native_collisions AS c ON r.native = c.native
          WHERE r.partition = 'train' AND COALESCE(c.label_count, 1) = 1
          GROUP BY r.vector, r.label;
        CREATE TABLE selected (row_id INTEGER PRIMARY KEY);
    """)
    available = _counts(db, "JOIN candidates USING(row_id)", "train")
    ambiguity = db.execute("""
        SELECT COUNT(*) FROM (
          SELECT vector FROM records JOIN candidates USING(row_id)
          GROUP BY vector HAVING MIN(target) != MAX(target)
        )
    """).fetchone()[0]
    achieved = {}
    with db:
        for dataset, quota in plan["training_quotas"].items():
            achieved[dataset] = {}
            for target, name in enumerate(TARGET_NAMES):
                result = db.execute("""
                    INSERT INTO selected
                    SELECT r.row_id FROM records AS r JOIN candidates USING(row_id)
                    WHERE r.dataset = ? AND r.target = ? ORDER BY r.rank, r.row_id LIMIT ?
                """, (dataset, target, quota[name]))
                achieved[dataset][name] = result.rowcount
        db.execute("INSERT INTO selected SELECT row_id FROM records WHERE partition != 'train'")
    return native_audit, available, ambiguity, achieved


def _shared_vectors(db):
    db.execute("""
        CREATE TABLE selected_vectors AS SELECT vector,
          SUM(partition = 'train') AS train_rows,
          SUM(partition = 'calibration') AS calibration_rows,
          SUM(partition = 'development_test') AS development_test_rows
        FROM records JOIN selected USING(row_id) GROUP BY vector
    """)
    overlap = {}
    for partition in PARTITIONS[1:]:
        count, rows = db.execute(f"""
            SELECT COUNT(*), COALESCE(SUM({partition}_rows), 0)
            FROM selected_vectors WHERE train_rows > 0 AND {partition}_rows > 0
        """).fetchone()
        overlap[partition] = {"shared_vectors": count, "holdout_rows_with_shared_vectors": rows}
    return overlap


def _write_splits(db, directory):
    splits = {}
    for partition in PARTITIONS:
        path = directory / f"{partition}.csv"
        with path.open("x", encoding="utf-8", newline="") as output:
            csv.writer(output, lineterminator="\n").writerow(OUTPUT_COLUMNS)
            output.writelines(row for row, in db.execute("""
                SELECT csv_row FROM selected JOIN records USING(row_id)
                WHERE partition = ? ORDER BY row_id
            """, (partition,)))
        with path.open("rb") as content:
            digest = hashlib.file_digest(content, "sha256").hexdigest()
        counts = _counts(db, "JOIN selected USING(row_id)", partition)
        splits[partition] = {
            "filename": path.name, "sha256": digest, "size_bytes": path.stat().st_size,
            "rows": sum(sum(labels.values()) for labels in counts.values()), "by_source_and_label": counts,
        }
    return splits


def build_corpus(raw_dir, output_dir, *, plan_path=DEFAULT_PLAN, chunk_size=50_000):
    """Write three deterministic split CSVs and their receipt without replacing existing data."""
    plan_bytes = Path(plan_path).read_bytes()
    plan = _validate_plan(json.loads(plan_bytes))
    raw_dir, output_dir = Path(raw_dir), Path(output_dir)
    if output_dir.exists():
        raise FileExistsError(f"Output directory already exists: {output_dir}")
    receipts = _qualification(plan)
    plan_sha = hashlib.sha256(plan_bytes).hexdigest()
    inventory = _pinned_json(BENCHMARKS / "dataset-inventory-v1.json", plan["inventory_sha256"], "Inventory")
    baseline = inventory["baseline"]["deployed_forest"]["fit_rows"]
    target = inventory["baseline"]["target"]
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".argus-corpus-", dir=output_dir.parent) as staging:
        staged = Path(staging) / "corpus"
        staged.mkdir()
        db = sqlite3.connect(Path(staging) / "corpus.sqlite")
        try:
            _initialize(db)
            sources = _stream_into_index(db, raw_dir, receipts, plan, chunk_size)
            native, available, ambiguity, achieved = _select_rows(db, plan)
            shared = _shared_vectors(db)
            splits = _write_splits(db, staged)
        finally:
            db.close()

        eligible_train = sum(report["accepted_rows"] for report in receipts
                             if report["source"]["capture_group"] in plan["assignments"]["train"])
        candidates = sum(sum(labels.values()) for labels in available.values())
        observed = splits["train"]["rows"]
        manifest = {
            "schema_version": 1, "version": plan["version"], "plan_sha256": plan_sha,
            "contract_sha256": plan["contract_sha256"], "inventory_sha256": plan["inventory_sha256"],
            "qualification_sha256": plan["qualification_sha256"], "feature_columns": list(FEATURE_COLUMNS),
            "sources": sources, "assignments": plan["assignments"], "splits": splits,
            "sealed_recording_families": plan["sealed_recording_families"],
            "native_record_audit": native, "selected_feature_overlap": shared,
            "training_pool": {
                "eligible_before_deduplication": eligible_train,
                "distinct_feature_and_label_pairs": candidates,
                "excluded_conflicting_native_rows": native["train"]["conflicting_native_rows"],
                "redundant_feature_and_label_rows": eligible_train - candidates - native["train"]["conflicting_native_rows"],
                "feature_vectors_with_both_binary_targets": ambiguity,
                "candidates_by_source_and_label": available,
            },
            "training_budget": {
                "baseline_rows": baseline, "target_rows": [target["min_training_rows"], target["max_training_rows"]],
                "requested_by_source_and_target": plan["training_quotas"], "observed_by_source_and_target": achieved,
                "shortfall": sum(sum(quota.values()) for quota in plan["training_quotas"].values()) - observed,
                "observed_rows": observed, "observed_multiplier": observed / baseline,
                "target_met": target["min_training_rows"] <= observed <= target["max_training_rows"],
            },
        }
        (staged / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if output_dir.exists():
            raise FileExistsError(f"Output directory already exists: {output_dir}")
        staged.rename(output_dir)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN)
    parser.add_argument("--chunk-size", type=int, default=50_000)
    options = parser.parse_args(argv)
    try:
        manifest = build_corpus(options.raw_dir, options.output_dir, plan_path=options.plan, chunk_size=options.chunk_size)
    except (OSError, ValueError, KeyError, sqlite3.Error, csv.Error) as error:
        parser.exit(1, f"Training corpus build failed: {error}\n")
    print(json.dumps(manifest["training_budget"], indent=2, sort_keys=True))
    print(f"Saved training, calibration and development-test splits to {options.output_dir}.")


if __name__ == "__main__":
    main()
