import json
from pathlib import Path

import numpy as np
import pytest

from src.capture_group_intervals import paired_group_uncertainty


@pytest.fixture
def settings():
    path = Path(__file__).resolve().parents[1] / "benchmarks" / "evaluation-protocol-v1.json"
    return json.loads(path.read_bytes())["uncertainty"]["paired_group_bootstrap"]


def test_one_recording_has_estimates_only(settings):
    report = paired_group_uncertainty({"day": (90, 10, 2, 8)}, {"day": (95, 5, 4, 6)}, settings)

    assert report["groups"] == {"total": 1, "scored": 1, "benign_bearing": 1, "attack_bearing": 1}
    assert report["candidate"]["attack_recall"] == {
        "estimate": 0.8, "interval": None, "available": False,
        "reason": "too_few_capture_groups", "valid_draws": 0,
    }
    assert report["baseline"]["benign_false_alert_rate"]["estimate"] == 0.05
    assert report["paired_attack_recall_gain"]["estimate"] == 0.2


def test_seeded_intervals_use_identical_whole_group_draws(settings):
    candidate = {}
    baseline = {}
    for i in range(5):
        candidate[f"benign-{i}"] = (10 + i, 1 + i, 0, 0)
        baseline[f"benign-{i}"] = (11 + i, i, 0, 0)
        candidate[f"attack-{i}"] = (0, 0, i + 1, 2 * i + 4)
        baseline[f"attack-{i}"] = (0, 0, i + 4, 2 * i + 1)

    report = paired_group_uncertainty(candidate, baseline, settings)
    reordered = paired_group_uncertainty(
        dict(reversed(list(candidate.items()))), dict(reversed(list(baseline.items()))), settings,
    )
    assert report == reordered
    assert report["groups"] == {"total": 10, "scored": 10, "benign_bearing": 5, "attack_bearing": 5}
    json.dumps(report, allow_nan=False)

    group_ids = sorted(candidate)
    rng = np.random.Generator(np.random.PCG64(settings["seed"]))
    sample = rng.integers(len(group_ids), size=(settings["draws"], len(group_ids)))
    candidate_totals = np.array([candidate[group] for group in group_ids])[sample].sum(axis=1)
    baseline_totals = np.array([baseline[group] for group in group_ids])[sample].sum(axis=1)
    attacks = candidate_totals[:, 2:].sum(axis=1)
    benign = candidate_totals[:, :2].sum(axis=1)

    metrics = [
        (report["candidate"]["attack_recall"], candidate_totals[:, 3], attacks),
        (report["candidate"]["benign_false_alert_rate"], candidate_totals[:, 1], benign),
        (report["baseline"]["attack_recall"], baseline_totals[:, 3], attacks),
        (report["baseline"]["benign_false_alert_rate"], baseline_totals[:, 1], benign),
        (report["paired_attack_recall_gain"], candidate_totals[:, 3] - baseline_totals[:, 3], attacks),
    ]
    for metric, numerator, denominator in metrics:
        valid = denominator > 0
        expected = np.quantile(numerator[valid] / denominator[valid], settings["interval"])
        assert metric["available"]
        assert metric["valid_draws"] == int(valid.sum())
        assert metric["interval"] == pytest.approx(expected)


def test_sparse_support_and_empty_group_do_not_supplant_recordings(settings):
    groups = {f"benign-{i}": (100, i, 0, 0) for i in range(9)}
    groups["no-rows"] = (0, 0, 0, 0)
    report = paired_group_uncertainty(groups, groups, settings)

    assert report["groups"] == {"total": 10, "scored": 9, "benign_bearing": 9, "attack_bearing": 0}
    assert report["candidate"]["attack_recall"]["reason"] == "no_class_support"
    assert report["candidate"]["attack_recall"]["estimate"] is None
    assert report["candidate"]["benign_false_alert_rate"]["reason"] == "too_few_capture_groups"

    groups["attack"] = (0, 0, 2, 8)
    report = paired_group_uncertainty(groups, groups, settings)
    assert report["candidate"]["attack_recall"]["reason"] == "too_few_class_bearing_groups"
    assert report["candidate"]["benign_false_alert_rate"]["available"]

    report = paired_group_uncertainty(groups, groups, {**settings, "minimum_attack_bearing_groups": 1})
    recall = report["candidate"]["attack_recall"]
    assert recall["reason"] == "too_few_valid_draws"
    assert 0 < recall["valid_draws"] < settings["minimum_valid_draw_share"] * settings["draws"]


def test_degenerate_metrics_do_not_get_zero_width_intervals(settings):
    counts = {str(i): (90 + i, 10, 2, 8) for i in range(10)}
    report = paired_group_uncertainty(counts, counts, settings)

    assert report["candidate"]["benign_false_alert_rate"]["available"]
    for statistic, estimate in (
        (report["candidate"]["attack_recall"], 0.8),
        (report["paired_attack_recall_gain"], 0.0),
    ):
        assert statistic["estimate"] == estimate
        assert statistic["interval"] is None
        assert not statistic["available"]
        assert statistic["reason"] == "degenerate_interval"
        assert statistic["valid_draws"] == settings["draws"]


@pytest.mark.parametrize(
    ("candidate", "baseline", "message"),
    [
        ({"a": (1, 0, 1, 0)}, {"b": (1, 0, 1, 0)}, "identical capture group"),
        ({"a": (1, 0, 1, 0)}, {"a": (0, 0, 1, 1)}, "same class support"),
        ({"a": (1, 0, -1, 2)}, {"a": (1, 0, 0, 1)}, "nonnegative integer"),
        ({"a": (1, 0, False, 1)}, {"a": (1, 0, 0, 1)}, "nonnegative integer"),
    ],
)
def test_rejects_noncomparable_capture_counts(candidate, baseline, message, settings):
    with pytest.raises(ValueError, match=message):
        paired_group_uncertainty(candidate, baseline, settings)
