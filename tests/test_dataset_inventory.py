import json

import pytest

from src.dataset_inventory import DEFAULT_INVENTORY, load_inventory


@pytest.fixture
def draft(tmp_path):
    path = tmp_path / "inventory.json"
    contents = json.loads(DEFAULT_INVENTORY.read_text(encoding="utf-8"))

    def save():
        path.write_text(json.dumps(contents), encoding="utf-8")
        return path

    return contents, save


def test_repository_inventory_keeps_pooled_derivatives_deferred():
    inventory = load_inventory()
    roles = {source["id"]: source["role"] for source in inventory["datasets"]}
    assert roles["trust-lab-v0"] == "reserved_test"
    assert roles["nf-uq-nids-v2"] == "deferred"
    assert roles["aseados-sdn-iot-publisher-2025-10-15"] == "regression"


def test_reencoded_development_data_cannot_be_reserved_as_independent(draft):
    contents, save = draft
    candidate = next(source for source in contents["datasets"] if source["id"] == "nf-uq-nids-v2")
    candidate["role"] = "reserved_test"
    with pytest.raises(ValueError, match="Recording family 'unsw-nb15' is already assigned"):
        load_inventory(save())


def test_target_must_match_measured_fitted_population(draft):
    contents, save = draft
    contents["baseline"]["deployed_forest"]["fit_rows"] += 1
    with pytest.raises(ValueError, match="target must be 5–6×"):
        load_inventory(save())


def test_inventory_rejects_inconsistent_publisher_asset_sizes(draft):
    contents, save = draft
    candidate = next(source for source in contents["datasets"] if source["id"] == "cse-cic-ids2018-aws-flow-csv")
    candidate["acquisition"]["objects"][0]["size_bytes"] -= 1
    with pytest.raises(ValueError, match="object sizes do not add up"):
        load_inventory(save())
