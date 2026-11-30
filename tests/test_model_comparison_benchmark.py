import json

import pytest

from src.model_comparison_benchmark import LEGACY_PRIMARY_ID, build_comparison_benchmark
from src.serving_bundle import ServingCatalog


def test_frozen_models_share_the_qualified_population():
    catalog = ServingCatalog()
    report = build_comparison_benchmark(catalog)
    population = report["population"]
    frozen = catalog.evaluation["development_testbed"]
    primary, *models = report["models"]

    assert report["reference_sha256"] == catalog.fingerprints["evaluation_sha256"]
    assert (primary["id"], primary["role"], primary["status"]) == (LEGACY_PRIMARY_ID, "primary", "unavailable")
    assert primary["metrics"] is None and primary["predictions"] is None
    assert population["sha256"] == frozen["receipt"]["sha256"]
    assert population["total_rows"] - population["eligible_rows"] == sum(population["exclusions"].values())
    assert population["eligible_rows"] == population["labeled_rows"] == frozen["receipt"]["rows"]
    assert len(models) == 7
    assert {model["id"] for model in models} == set(frozen["candidates"])
    for model in models:
        candidate_id = model["id"]
        entry = frozen["candidates"][candidate_id]
        assert model["status"] == "scored"
        assert model["artifact_sha256"] == entry["artifact"]["sha256"]
        assert model["cutoff"]["comparison"] == entry["cutoff"]["comparison"]
        assert model["cutoff"]["threshold"] == entry["cutoff"]["threshold"]
        assert model["metrics"] == entry["pooled"]
        assert sum(model["predictions"].values()) == population["eligible_rows"]
        if model["role"] == "baseline":
            assert (candidate_id, model["predictions"]["attack"]) == ("always_benign", 0)
    json.dumps(report, allow_nan=False)


@pytest.mark.parametrize(("section", "field", "value", "error"), [
    ("cutoff", "threshold", 0.5, "operating point"),
    ("artifact", "sha256", "a" * 64, "artifact"),
    ("pooled", "confusion_matrix", [[0, 0], [0, 0]], "confusion counts"),
    ("pooled", "accuracy", 1.0, "metric values"),
])
def test_frozen_comparison_rejects_inconsistent_model_evidence(section, field, value, error):
    catalog = ServingCatalog()
    catalog.evaluation["development_testbed"]["candidates"]["boosted_trees"][section][field] = value

    with pytest.raises(ValueError, match=error):
        build_comparison_benchmark(catalog)
