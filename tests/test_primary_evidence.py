from types import SimpleNamespace

import pandas as pd
import pytest

from src.evidence_store import query_flows, store_evidence
from src.incident_store import query_incidents
from src.replay_store import read_replay, read_replay_window


@pytest.fixture
def capture_evidence(tmp_path):
    capture = pd.DataFrame({
        "Timestamp": [
            "2025-05-01T00:00:01Z", "2025-05-01T00:01:02Z", "2025-05-01T00:01:03Z",
            "2025-05-01T00:02:02Z", "2025-05-01T00:02:03Z", "2025-05-01T00:03:03Z", None,
        ],
        "Source IP": ["192.0.2.1", "192.0.2.2", "192.0.2.2", "192.0.2.3", "192.0.2.3", "192.0.2.4", "192.0.2.5"],
        "Destination IP": ["198.51.100.1"] * 4 + ["198.51.100.2"] * 3,
    })
    results = pd.DataFrame({
        "predicted_class": ["DDoS", "BENIGN", "BENIGN", "DDoS", "BENIGN", "BENIGN", "BENIGN"],
        "is_binary_classifier_attack": [False, True, False, False, False, False, False],
        "is_anomaly": [False, False, True, False, False, False, False],
        "is_source_burst_alert": [False, False, False, True, False, False, False],
    })
    source_events = [{
        "source_ip": "192.0.2.3",
        "window_start": "2025-05-01T00:02:00Z",
        "flow_count": 2,
    }]
    path = tmp_path / "evidence.sqlite3"

    def store(*, primary=None):
        if primary is not None:
            results["is_primary_model_alert"] = pd.array(primary, dtype="boolean")
        return store_evidence(
            path, results, capture, SimpleNamespace(feature_columns=[], generalized_model_ready=True),
            source_events, [], [False, False, False, False, False, True, False],
        )

    return path, store


def _flow_numbers(path, *, signal="all", incident_id=None):
    page = query_flows(path, q="", signal=signal, event_id=None, incident_id=incident_id, limit=50, offset=0)
    return [row["flow_number"] for row in page["rows"]]


def _replay_counts(path):
    return [window["flagged_flow_count"] for window in read_replay(path)["overview"]]


def test_active_primary_controls_replay_and_incidents_while_keeping_independent_signals(capture_evidence):
    path, store = capture_evidence
    summary = store(primary=[False, None, True, False, None, True, True])

    assert summary["model_signals"] == {"known": 2, "binary": 1, "anomaly": 1, "primary": 3}
    assert _flow_numbers(path, signal="primary") == [3, 6, 7]
    assert _flow_numbers(path, signal="known") == [1, 4]
    assert _flow_numbers(path, signal="binary") == [2]
    assert _replay_counts(path) == [0, 1, 1, 1]
    assert summary["replay"]["untimed_flows"] == 1

    incidents = query_incidents(path, limit=50, offset=0)["incidents"]
    assert [_flow_numbers(path, incident_id=incident["incident_id"]) for incident in incidents] == [[3], [4, 5], [6], [7]]
    assert [incident["signals"] for incident in incidents] == [
        {"anomaly": 1, "primary": 1}, {"known": 1, "source": 1}, {"target": 1, "primary": 1}, {"primary": 1},
    ]

    inspected = read_replay_window(
        path, 1, flow_limit=25, flow_offset=0, event_limit=10, event_offset=0,
        incident_limit=10, incident_offset=0,
    )
    assert inspected["window"]["flagged_flow_count"] == 1
    assert [flow["is_primary_model_alert"] for flow in inspected["flows"]["rows"]] == [None, True]


@pytest.mark.parametrize("primary_count,replay_counts", [(None, [1, 2, 1, 1]), (0, [0, 0, 1, 1])])
def test_absent_primary_keeps_legacy_behavior_and_unscored_primary_stays_active(
    capture_evidence, primary_count, replay_counts,
):
    path, store = capture_evidence
    summary = store(primary=None if primary_count is None else [None] * 7)

    expected_members = 6 if primary_count is None else 3
    assert summary["incidents"]["flow_count"] == expected_members
    assert ("primary" in summary["model_signals"]) == (primary_count is not None)
    assert summary["model_signals"].get("primary") == primary_count
    assert _flow_numbers(path, signal="primary") == []
    assert _replay_counts(path) == replay_counts
