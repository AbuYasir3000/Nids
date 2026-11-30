import csv
import hashlib
import json

import joblib
import numpy as np
import pytest

import src.train_candidates as trainer
from src.candidate_models import attack_scores
from src.training_flow_contract import CONTRACT_BYTES, FEATURE_COLUMNS


@pytest.fixture
def small_corpus(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    matrices = {}
    manifest = {
        "schema_version": 1,
        "version": "netraids-training-corpus-v1",
        "feature_columns": list(FEATURE_COLUMNS),
        "contract_sha256": hashlib.sha256(CONTRACT_BYTES).hexdigest(),
        "assignments": {
            "train": ["training-day"],
            "calibration": ["calibration-day"],
            "development_test": ["development-day"],
        },
        "sealed_recording_families": ["unopened-external"],
        "splits": {},
    }
    for split, spec in {
        "train": ([1, 3, 5, 25], [61, 83, 99, 125]),
        "calibration": ([2001, 2005], [9001, 9005]),
    }.items():
        benign, attack = spec
        rows = []
        for label, bases in (("BENIGN", benign), ("Attack", attack)):
            for base in bases:
                features = [base + index for index in range(len(FEATURE_COLUMNS))]
                if base == 25:
                    features[-1] = None
                rows.append(["test-source", manifest["assignments"][split][0], label, int(label != "BENIGN"), *features])
        path = corpus / f"{split}.csv"
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["dataset_id", "capture_group", "label", "target", *FEATURE_COLUMNS])
            writer.writerows(rows)
        data = path.read_bytes()
        manifest["splits"][split] = {
            "filename": path.name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
            "rows": len(rows),
            "by_source_and_label": {"test-source": {"BENIGN": len(benign), "Attack": len(attack)}},
        }
        matrices[split] = np.array([row[4:] for row in rows], dtype=float)

    reference = tmp_path / "reference.json"
    data = json.dumps(manifest).encode("utf-8")
    reference.write_bytes(data)
    (corpus / "manifest.json").write_bytes(data)
    return corpus, reference, matrices


def test_candidate_training_uses_only_allowed_partitions_and_reloads_artifacts(small_corpus, tmp_path):
    corpus, reference, matrices = small_corpus
    output = tmp_path / "candidates"
    assert not (corpus / "development_test.csv").exists()

    report = trainer.train_candidates(corpus, output, reference_path=reference)

    assert report["scope"] == "calibration_diagnostics"
    assert set(report["inputs"]) == {"train", "calibration"}
    assert report["unopened_partitions"] == ["development_test"]
    assert report["sealed_recording_families"] == ["unopened-external"]
    assert set(report["candidates"]) == {
        "random_forest", "isolation_forest", "linear_regression", "logistic_regression",
        "deep_learning", "boosted_trees", "always_benign",
    }
    assert json.loads((output / "manifest.json").read_text(encoding="utf-8")) == report
    assert {path.name for path in output.iterdir()} == {
        "manifest.json", *(f"{name}.joblib" for name in report["candidates"]),
    }
    for name, summary in report["candidates"].items():
        calibration = summary["calibration"]
        assert calibration["scored_rows"] == len(matrices["calibration"])
        assert (calibration["positive_rows"], calibration["negative_rows"]) == (2, 2)
        artifact = summary["artifact"]
        assert artifact["filename"] == f"{name}.joblib"
        path = output / artifact["filename"]
        data = path.read_bytes()
        assert artifact["sha256"] == hashlib.sha256(data).hexdigest()
        assert artifact["size_bytes"] == len(data)
        assert artifact["reload_fixture_rows"] == len(matrices["calibration"])
        bundle = joblib.load(path)
        assert bundle["scope"] == "phase17-research-candidate"
        assert bundle["configuration"]["training_csv_sha256"] == report["inputs"]["train"]["sha256"]
        fitted = bundle["candidate"]
        assert fitted.id == name
        scores = attack_scores(fitted, matrices["calibration"])
        assert calibration["score_sha256"] == hashlib.sha256(scores.astype("<f8").tobytes()).hexdigest()

        if name in {"linear_regression", "isolation_forest"}:
            train_rows = matrices["train"][:4] if name == "isolation_forest" else matrices["train"]
            assert summary["fit_rows"] == len(train_rows)
            observed = fitted.estimator.named_steps["imputer"].statistics_
            np.testing.assert_array_equal(observed, np.nanmedian(train_rows, axis=0))
        if name == "always_benign":
            assert calibration["confusion_matrix"] == [[2, 0], [2, 0]]
            np.testing.assert_array_equal(scores, [0, 0, 0, 0])

    assert report["candidates"]["isolation_forest"]["fit_targets"] == {"benign": 4, "attack": 0}
    with pytest.raises(FileExistsError, match="Output directory already exists"):
        trainer.train_candidates(corpus, output, reference_path=reference)
    assert json.loads((output / "manifest.json").read_text(encoding="utf-8")) == report


def test_candidate_training_rejects_stale_calibration_before_fit(small_corpus, tmp_path, monkeypatch):
    corpus, reference, _ = small_corpus
    calibration = corpus / "calibration.csv"
    data = calibration.read_bytes()
    changed = data.replace(b"test-source", b"rest-source", 1)
    assert len(data) == len(changed) and data != changed
    calibration.write_bytes(changed)
    output = tmp_path / "candidates"

    def fail_if_fitting(*args):
        pytest.fail("Candidate fitting began before calibration fingerprint verification")

    monkeypatch.setattr(trainer, "build_candidates", fail_if_fitting)
    with pytest.raises(ValueError, match="calibration file fingerprint"):
        trainer.train_candidates(corpus, output, reference_path=reference)
    assert not output.exists()


def test_candidate_training_rejects_a_manifest_that_differs_from_the_reference(small_corpus, tmp_path):
    corpus, reference, _ = small_corpus
    manifest = corpus / "manifest.json"
    manifest.write_bytes(manifest.read_bytes() + b"\n")
    output = tmp_path / "candidates"

    with pytest.raises(ValueError, match="does not match the frozen Phase 16 reference"):
        trainer.train_candidates(corpus, output, reference_path=reference)
    assert not output.exists()
