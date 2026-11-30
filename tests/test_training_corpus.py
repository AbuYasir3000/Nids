import json
import sqlite3

import pytest

from src.training_corpus import DEFAULT_PLAN, _initialize, _select_rows, _shared_vectors, load_plan


@pytest.fixture
def draft(tmp_path):
    plan = json.loads(DEFAULT_PLAN.read_text(encoding="utf-8"))
    path = tmp_path / "training-corpus.json"

    def save():
        path.write_text(json.dumps(plan), encoding="utf-8")
        return path

    return plan, save


def test_repository_plan_resolves_pins_from_a_copied_manifest(tmp_path):
    path = tmp_path / "training-corpus.json"
    path.write_bytes(DEFAULT_PLAN.read_bytes())
    assert load_plan(path) == load_plan(DEFAULT_PLAN)


@pytest.mark.parametrize("partition", ["train", "calibration"])
def test_plan_rejects_duplicate_recording_groups(draft, partition):
    plan, save = draft
    assignments = plan["assignments"]
    assignments[partition].append(assignments["train"][0])
    with pytest.raises(ValueError, match="(?i)duplicate recording group"):
        load_plan(save())


def test_plan_rejects_an_unassigned_qualified_recording_group(draft):
    plan, save = draft
    plan["assignments"]["train"].pop()
    with pytest.raises(ValueError, match="(?i)group|assign"):
        load_plan(save())


def test_plan_rejects_removing_a_sealed_external_recording_family(draft):
    plan, save = draft
    plan["sealed_recording_families"].pop()
    with pytest.raises(ValueError, match="(?i)sealed recording families"):
        load_plan(save())


@pytest.mark.parametrize("manifest", ["inventory", "qualification", "contract"])
def test_plan_rejects_a_changed_manifest_fingerprint(draft, manifest):
    plan, save = draft
    plan[f"{manifest}_sha256"] = "0" * 64
    with pytest.raises(ValueError, match=rf"(?i){manifest}.*fingerprint"):
        load_plan(save())


def _insert_records(db, rows):
    db.executemany(
        "INSERT INTO records(partition, dataset, label, target, vector, native, rank, csv_row) "
        "VALUES (?, 'source-a', ?, ?, ?, ?, X'01', '')",
        rows,
    )


def test_training_deduplication_and_feature_overlap_preserve_distinct_evaluation_rows():
    with sqlite3.connect(":memory:") as db:
        _initialize(db)
        _insert_records(db, [
            ("train", "BENIGN", 0, b"shared", b"one"),
            ("train", "BENIGN", 0, b"shared", b"two"),
            ("train", "Attack", 1, b"shared", b"three"),
            ("train", "BENIGN", 0, b"conflict", b"ambiguous"),
            ("train", "Attack", 1, b"conflict", b"ambiguous"),
            ("calibration", "BENIGN", 0, b"shared", b"separate"),
            ("development_test", "Attack", 1, b"shared", b"held-out"),
            ("development_test", "Attack", 1, b"shared", b"held-out"),
        ])
        plan = {"training_quotas": {"source-a": {"benign": 2, "attack": 2}}}
        native, pool, ambiguous, achieved = _select_rows(db, plan)
        assert native["train"]["conflicting_native_rows"] == 2
        assert native["development_test"]["repeated_same_label_rows"] == 1
        assert pool == {"source-a": {"BENIGN": 1, "Attack": 1}}
        assert ambiguous == 1
        assert achieved == {"source-a": {"benign": 1, "attack": 1}}
        assert _shared_vectors(db)["development_test"] == {
            "shared_vectors": 1, "holdout_rows_with_shared_vectors": 2,
        }


def test_exact_native_overlap_blocks_publication():
    with sqlite3.connect(":memory:") as db:
        _initialize(db)
        _insert_records(db, [
            ("train", "BENIGN", 0, b"vector", b"same-native-row"),
            ("development_test", "BENIGN", 0, b"vector", b"same-native-row"),
        ])
        with pytest.raises(ValueError, match="native record overlap across partitions"):
            _select_rows(db, {})
