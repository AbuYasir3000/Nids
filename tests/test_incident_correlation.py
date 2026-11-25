import json
import unittest

import numpy as np
import pandas as pd

from src.incident_correlation import correlate_incidents
from src.traffic_features import behavioral_flow_metadata


_MINUTE = "2024-03-11T00:12:00+00:00"


def metadata(rows):
    return behavioral_flow_metadata(pd.DataFrame(
        rows, columns=["Source IP", "Destination IP", "Timestamp"],
    ))


def event(event_id, kind, endpoint, flow_count):
    endpoint_field = "source_ip" if kind == "source" else "destination_ip"
    return {
        "event_id": event_id,
        "kind": kind,
        endpoint_field: endpoint,
        "window_start": _MINUTE,
        "flow_count": np.int64(flow_count),
    }


def flags(**signals):
    return {name: pd.Series(values, dtype="boolean") for name, values in signals.items()}


class IncidentCorrelationTests(unittest.TestCase):
    def test_shared_flow_edges_merge_behavioral_events_transitively(self):
        flows = metadata([
            ("192.0.2.1", "198.51.100.1", "2024-03-11T00:12:00Z"),
            ("192.0.2.1", "198.51.100.1", "2024-03-11T00:12:05Z"),
            ("192.0.2.1", "198.51.100.2", "2024-03-11T00:12:15Z"),
            ("192.0.2.2", "198.51.100.1", "2024-03-11T00:12:40Z"),
            ("192.0.2.2", "198.51.100.3", "2024-03-11T01:12:41+01:00"),
            ("192.0.2.3", "198.51.100.1", "2024-03-11T00:12:59Z"),
            ("192.0.2.4", "198.51.100.2", "2024-03-11T00:12:02Z"),
            ("192.0.2.4", "198.51.100.3", "2024-03-11T00:12:59Z"),
            ("192.0.2.1", "198.51.100.1", "2024-03-11T00:13:00Z"),
        ])
        events = [
            event("source-1", "source", "192.0.2.1", 3),
            event("source-2", "source", "192.0.2.2", 2),
            event("source-3", "source", "192.0.2.4", 2),
            event("target-1", "target", "198.51.100.1", 4),
        ]
        signals = flags(
            known=[True, None, False, False, False, True, False, False, True],
            source=[True, True, False, True, True, False, True, True, False],
        )
        incidents, members = correlate_incidents(flows, signals, events)
        self.assertEqual(
            (incidents, members), correlate_incidents(flows, signals, list(reversed(events))),
        )
        json.dumps(incidents, allow_nan=False)

        overlap, separate, next_minute = incidents
        self.assertEqual([incident["flow_count"] for incident in incidents], [6, 2, 1])
        self.assertEqual(overlap["window_start"], _MINUTE)
        self.assertEqual(overlap["first_seen"], _MINUTE)
        self.assertEqual(overlap["last_seen"], "2024-03-11T00:12:59+00:00")
        self.assertEqual(overlap["signals"], {"known": 2, "source": 4})
        self.assertEqual(overlap["event_links"], [
            {"source_event_id": "source-1", "target_event_id": "target-1",
             "shared_flow_count": 2, "example_flow_number": 1},
            {"source_event_id": "source-2", "target_event_id": "target-1",
             "shared_flow_count": 1, "example_flow_number": 4},
        ])
        self.assertEqual([item["event_id"] for item in overlap["events"]], ["source-1", "source-2", "target-1"])
        self.assertEqual(separate["source_ip"], "192.0.2.4")
        self.assertEqual(separate["event_links"], [])
        self.assertEqual(next_minute["kind"], "model_window")
        self.assertEqual([row for incident, row in members if incident == overlap["incident_id"]], list(range(1, 7)))
        self.assertEqual([row for _, row in members], list(range(1, 10)))

    def test_model_only_groups_require_direction_minute_and_observed_endpoints(self):
        rows = [
            ("192.0.2.1", "198.51.100.1", "2024-03-11T00:12:59Z"),
            ("192.0.2.1", "198.51.100.1", "2024-03-11T00:12:14Z"),
            ("198.51.100.1", "192.0.2.1", "2024-03-11T00:12:20Z"),
            ("192.0.2.1", "198.51.100.1", "2024-03-11T00:13:00Z"),
            ("192.0.2.1", None, "2024-03-11T00:12:30Z"),
            ("192.0.2.1", None, "2024-03-11T00:12:30Z"),
            ("192.0.2.1", "198.51.100.1", "2024-03-11T00:12:01Z"),
            ("192.0.2.1", "198.51.100.1", None),
        ]
        flows = metadata(rows)
        flows.index = pd.Index(range(100, 100 + len(flows)))
        signals = flags(
            binary=[True, False, True, True, False, False, None, True],
            anomaly=[False, True, False, False, True, True, None, False],
            agreement=[True] * 8,
        )
        incidents, members = correlate_incidents(flows, signals, [])
        self.assertEqual([item["kind"] for item in incidents], [
            "model_window", "model_window", "single_flow", "single_flow", "model_window", "single_flow",
        ])
        self.assertEqual([row for _, row in members], [1, 2, 3, 5, 6, 4, 8])
        self.assertEqual([item["incident_id"] for item in incidents], [f"incident-{i:06d}" for i in range(1, 7)])
        self.assertEqual(incidents[0]["first_seen"], "2024-03-11T00:12:14+00:00")
        self.assertEqual(incidents[0]["signals"], {"binary": 1, "anomaly": 1})
        self.assertIn("destination address", incidents[2]["reasons"][0])
        self.assertIsNone(incidents[-1]["first_seen"])
        self.assertIn("capture timestamp", incidents[-1]["reasons"][0])

    def test_unflagged_flows_and_unmatched_events_build_no_incidents(self):
        flows = metadata([("192.0.2.1", "198.51.100.1", "2024-03-11T00:12:06Z")])
        events = [event("source-1", "source", "192.0.2.9", 1)]
        self.assertEqual(correlate_incidents(flows, flags(known=[None]), events), ([], []))

    def test_cancellation_can_interrupt_a_large_correlation(self):
        flows = metadata([("192.0.2.1", "198.51.100.1", _MINUTE)] * 3000)
        stages = []

        def checkpoint(stage):
            stages.append(stage)
            if len(stages) == 3:
                raise InterruptedError("operator canceled")

        with self.assertRaisesRegex(InterruptedError, "operator canceled"):
            correlate_incidents(flows, flags(known=[True] * 3000), [], checkpoint=checkpoint)
        self.assertEqual(stages, ["correlating_incidents"] * 3)
