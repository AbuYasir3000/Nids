import json
import shutil

import numpy as np
import pandas as pd
import pytest

from src.heldout_evaluation import load_development_matrix, measure_scored_population
from src.prepare_scaling_arms import ARM_REFERENCE, DEFAULT_REFERENCE, _select_pooled_rows, load_experiment
from src.run_phase19_evaluation import _load_scaling_models


def test_pooled_subsample_is_deterministic_and_balanced_within_source():
    features = np.arange(16 * 7).reshape(16, 7)
    categories = np.repeat([0, 1, 0, 1], 4)
    sources = np.repeat(["2017", "2018"], 8)
    labels = np.where(categories == 0, "BENIGN", "attack")
    quota = {source: {"benign": 2, "attack": 2} for source in ("2017", "2018")}
    indices = _select_pooled_rows(features, categories, sources, labels, quota, "fixed")
    assert np.all(np.diff(indices) > 0)
    assert np.array_equal(indices, _select_pooled_rows(features, categories, sources, labels, quota, "fixed"))
    for source in quota:
        for target in (0, 1):
            assert int(((sources[indices] == source) & (categories[indices] == target)).sum()) == 2


def test_cutoff_drift_fails_before_loading_an_artifact(tmp_path):
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    shutil.copyfile(DEFAULT_REFERENCE, corpus_dir / "manifest.json")
    plan, plan_sha, _, selection, candidates, _, _ = load_experiment(corpus_dir)
    arms = tmp_path / "arms"
    arms.mkdir()
    local = json.loads(ARM_REFERENCE.read_bytes())
    local["arms"]["pooled_450k"]["cutoff"]["threshold"] = 0.01
    (arms / "manifest.json").write_text(json.dumps(local))
    with pytest.raises(ValueError, match="pre-scoring lock"):
        _load_scaling_models(arms, plan_sha, plan, candidates, selection)


def test_locked_threshold_and_capture_group_counts_cover_the_same_rows():
    metadata = pd.DataFrame({
        "capture_id": ["a", "b", "a", "b"], "capture_group": ["recording_day"] * 4,
        "label": ["BENIGN", "DDoS", "BENIGN", "PortScan"],
    })
    result = measure_scored_population([0.5, 0.51, 0.6, 0.5], [0, 1, 0, 1], metadata,
                                       {"comparison": ">", "threshold": 0.5})
    assert result["pooled"]["confusion_matrix"] == [[1, 1], [1, 1]]
    assert result["by_capture"]["a"]["attack_recall"] is None
    assert result["by_capture"]["b"]["benign_false_positive_rate"] is None
    assert result["by_group"]["recording_day"]["confusion_matrix"] == [[1, 1], [1, 1]]
    assert result["by_attack_class"]["PortScan"]["false_negatives"] == 1


def test_development_loader_rejects_changed_bytes(tmp_path):
    manifest = json.loads(DEFAULT_REFERENCE.read_bytes())
    (tmp_path / "development_test.csv").write_text("changed\n")
    with pytest.raises(ValueError, match="development file fingerprint"):
        load_development_matrix(tmp_path, manifest)
