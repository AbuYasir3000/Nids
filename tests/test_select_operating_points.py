import hashlib

import numpy as np
import pytest

import src.select_operating_points as selector


def test_cutoff_excludes_all_flows_tied_at_first_forbidden_benign_score():
    scores = np.array([0.9, 0.7, 0.7, 0.7, 0.2, 0.95, 0.7, 0.1])
    targets = np.array([0, 0, 0, 0, 0, 1, 1, 1])

    result = selector.calibrate_cutoff(scores, targets, 2, 5)

    assert result["comparison"] == ">"
    assert result["threshold"] == 0.7
    assert result["false_alert_budget"] == 2
    assert result["boundary_benign_ties"] == 3
    alerts = scores > result["threshold"]
    assert np.count_nonzero(alerts & (targets == 0)) == 1
    assert np.count_nonzero(alerts & (targets == 1)) == 1


def test_cutoff_uses_the_full_integer_budget_for_distinct_benign_scores():
    scores = np.array([0.6, 0.61, 0.9, 0.2, 0.7, 0.5])
    targets = np.array([0, 1, 0, 0, 0, 0])

    result = selector.calibrate_cutoff(scores, targets, 1, 2)

    assert result["threshold"] == 0.6
    assert result["false_alert_budget"] == 2
    assert result["boundary_benign_ties"] == 1
    assert np.count_nonzero((scores > result["threshold"]) & (targets == 0)) == 2


@pytest.mark.parametrize("numerator,denominator", [(0, 1), (1, 1000)])
def test_cutoff_accepts_zero_false_alerts_without_rounding_the_score(numerator, denominator):
    just_above = np.nextafter(2.0, np.inf)
    scores = np.array([2.0, 0.0, just_above, 2.0])

    result = selector.calibrate_cutoff(scores, np.array([0, 0, 1, 1]), numerator, denominator)

    assert result["threshold"] == 2.0
    assert result["comparison"] == ">"
    assert result["false_alert_budget"] == 0
    np.testing.assert_array_equal(scores > result["threshold"], [False, False, True, False])


@pytest.mark.parametrize(
    "scores,targets,numerator,denominator",
    [
        ([], [], 0, 1),
        ([0.2, 0.3], [0], 0, 1),
        ([[0.2], [0.3]], [0, 1], 0, 1),
        ([0.2, 0.3], [0, 2], 0, 1),
        ([0.2, 0.3], [1, 1], 0, 1),
        ([np.nan, 0.3], [0, 1], 0, 1),
        ([0.2, np.inf], [0, 1], 0, 1),
        ([0.2, 0.3], [0, 1], -1, 1),
        ([0.2, 0.3], [0, 1], 2, 1),
        ([0.2, 0.3], [0, 1], 0, 0),
    ],
)
def test_cutoff_rejects_invalid_scores_targets_or_budget(scores, targets, numerator, denominator):
    with pytest.raises(ValueError):
        selector.calibrate_cutoff(np.array(scores), np.array(targets), numerator, denominator)


def _candidate_result(candidate_id, true_positives, false_positives, artifact_bytes):
    return {
        "candidate_id": candidate_id,
        "metrics": {
            "attack_recall": true_positives / 100,
            "confusion_matrix": [[10000 - false_positives, false_positives], [100 - true_positives, true_positives]],
        },
        "artifact_bytes": artifact_bytes,
    }


def test_ranking_is_deterministic_and_only_nominates_a_candidate_at_the_recall_floor():
    candidates = [
        _candidate_result("isolation_forest", 9, 0, 80),
        _candidate_result("deep_learning", 10, 1, 100),
        _candidate_result("linear_regression", 10, 0, 300),
        _candidate_result("logistic_regression", 10, 0, 150),
        _candidate_result("boosted_trees", 10, 0, 150),
        _candidate_result("random_forest", 11, 3, 500),
    ]
    expected_order = [
        "random_forest", "boosted_trees", "logistic_regression", "linear_regression",
        "deep_learning", "isolation_forest",
    ]

    assert selector.rank_candidates(candidates, 0.11) == (expected_order, "random_forest")
    assert selector.rank_candidates(candidates[::-1], 0.12) == (expected_order, None)


@pytest.mark.parametrize(
    "actual", [b"different artifact", b"longer than the bounded read"],
    ids=["same-size-different-checksum", "unexpected-size"],
)
def test_load_refuses_unverified_artifact_bytes_before_deserializing(tmp_path, monkeypatch, actual):
    expected = b"candidate artifact"
    candidate_id = "random_forest"
    filename = f"{candidate_id}.joblib"
    (tmp_path / filename).write_bytes(actual)
    receipt = {"artifact": {
        "filename": filename,
        "sha256": hashlib.sha256(expected).hexdigest(),
        "size_bytes": len(expected),
    }}

    def fail_if_loading(*args, **kwargs):
        pytest.fail("An artifact was deserialized before verifying its bytes")

    monkeypatch.setattr(selector.joblib, "load", fail_if_loading)
    with pytest.raises(ValueError, match="(?i)fingerprint|sha-?256|checksum|digest|size"):
        selector.load_verified_candidate(tmp_path, candidate_id, receipt, {})
