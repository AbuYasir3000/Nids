"""Correlate observed flow evidence into deterministic capture incidents."""

from collections import defaultdict

import numpy as np
import pandas as pd


CORRELATION_VERSION = "argus-incident-correlation-v1"
_LEGACY_MODEL_SIGNALS = ("known", "binary", "anomaly")
_SIGNALS = (*_LEGACY_MODEL_SIGNALS, "source", "multiport", "target", "primary")
_METADATA_COLUMNS = ("source_ip", "destination_ip", "window_start", "timestamp")
_CHECKPOINT_ROWS = 2048
_EVENT_COUNTS = (
    "flow_count", "unique_destination_ports", "unique_destination_ips", "source_flow_threshold",
    "destination_port_diversity_threshold", "unanswered", "known_packet_count_flows",
    "unknown_packet_count_flows", "unique_sources", "flow_threshold",
)


def _checkpoint(checkpoint, row):
    if checkpoint is not None and row % _CHECKPOINT_ROWS == 0:
        checkpoint("correlating_incidents")


def _find(parents, node):
    while parents[node] != node:
        parents[node] = parents[parents[node]]
        node = parents[node]
    return node


def _event_summary(event, host_field, window):
    summary = {
        "event_id": event["event_id"],
        "kind": event["kind"],
        "window_start": window.isoformat(),
        host_field: event[host_field],
    }
    if event.get("classification"):
        summary["classification"] = event["classification"]
    if event.get("reasons"):
        summary["reasons"] = list(event["reasons"])
    for field in _EVENT_COUNTS:
        if pd.notna(event.get(field)):
            summary[field] = int(event[field])
    for field in ("unanswered_share", "packet_count_coverage"):
        value = event.get(field)
        if pd.notna(value) and np.isfinite(value):
            summary[field] = float(value)
    return summary


def _behavioral_groups(sources, destinations, windows, events, checkpoint):
    """Return flow and event memberships for connected behavioral windows."""
    event_by_key = {"source": {}, "target": {}}
    event_summaries = []
    for index, event in enumerate(events):
        _checkpoint(checkpoint, index)
        kind = event["kind"]
        host_field = "source_ip" if kind == "source" else "destination_ip"
        window = pd.Timestamp(event["window_start"])
        event_by_key[kind][(event[host_field], window)] = index
        event_summaries.append(_event_summary(event, host_field, window))

    parents = list(range(len(events)))
    weights = [1] * len(events)
    anchors = {}
    overlaps = {}
    for row, (source, destination, window) in enumerate(zip(sources, destinations, windows)):
        _checkpoint(checkpoint, row)
        if window is None:
            continue
        source_anchor = event_by_key["source"].get((source, window))
        target_anchor = event_by_key["target"].get((destination, window))
        if source_anchor is not None and target_anchor is not None:
            overlap = overlaps.setdefault((source_anchor, target_anchor), [0, row + 1])
            overlap[0] += 1
            left, right = _find(parents, source_anchor), _find(parents, target_anchor)
            if left != right:
                if weights[left] < weights[right]:
                    left, right = right, left
                parents[right] = left
                weights[left] += weights[right]
        if source_anchor is not None:
            anchors[row] = source_anchor
        elif target_anchor is not None:
            anchors[row] = target_anchor

    groups = defaultdict(list)
    for index, (row, anchor) in enumerate(anchors.items()):
        _checkpoint(checkpoint, index)
        groups[_find(parents, anchor)].append(row)
    event_groups = defaultdict(list)
    for index, event in enumerate(event_summaries):
        _checkpoint(checkpoint, index)
        event_groups[_find(parents, index)].append(event)
    event_links = defaultdict(list)
    for index, ((source, target), (shared_count, example_flow)) in enumerate(overlaps.items()):
        _checkpoint(checkpoint, index)
        event_links[_find(parents, source)].append({
            "source_event_id": events[source]["event_id"],
            "target_event_id": events[target]["event_id"],
            "shared_flow_count": shared_count,
            "example_flow_number": example_flow,
        })
    return groups, event_groups, event_links, anchors


def _describe_group(kind, events, source, destination, window):
    if kind == "behavioral":
        if len(events) > 1:
            return "Overlapping behavioral events", [
                "Linked source and target events are connected by shared capture flows within the same UTC minute.",
                "The incident includes the flows from every linked event.",
            ]
        if events[0]["kind"] == "source":
            return "Source-minute activity", [
                "The flows share the source address and UTC minute of a matched behavioral event.",
            ]
        return "Target-minute activity", [
            "The flows share the destination address and UTC minute of a matched behavioral event.",
        ]
    if kind == "model_window":
        return "Flagged endpoint activity", [
            "The flagged flows share an exact source and destination address pair within one UTC minute.",
        ]

    missing = [
        label for label, value in (
            ("source address", source),
            ("destination address", destination),
            ("capture timestamp", window),
        ) if value is None
    ]
    return "Standalone flagged flow", [
        f"Missing grouping evidence for this flow ({', '.join(missing)}).",
    ]


def _summarize_group(kind, rows, group_events, links, observed, signals):
    sources, destinations, windows, timestamps = observed
    first_row = rows[0]
    window = windows[first_row]
    source = sources[first_row]
    destination = destinations[first_row]
    title, reasons = _describe_group(kind, group_events, source, destination, window)
    observed_times = [timestamps[row] for row in rows if timestamps[row] is not None]
    first_seen = min(observed_times, default=None)
    last_seen = max(observed_times, default=None)
    breakdown = signals[rows].sum(axis=0).tolist()

    return (first_seen is None, first_seen, first_row), {
        "kind": kind,
        "title": title,
        "flow_count": len(rows),
        "window_start": window.isoformat() if kind != "single_flow" else None,
        "first_seen": first_seen.isoformat() if first_seen is not None else None,
        "last_seen": last_seen.isoformat() if last_seen is not None else None,
        "source_ip": source if all(sources[row] == source for row in rows) else None,
        "destination_ip": destination if all(destinations[row] == destination for row in rows) else None,
        "reasons": reasons,
        "signals": {key: count for key, count in zip(_SIGNALS, breakdown) if count},
        "events": group_events,
        "event_links": links,
    }


def correlate_incidents(metadata, flags, events, *, checkpoint=None):
    """Return incidents and their original 1-based flow membership pairs.

    Related behavioral events must share at least one member flow. Remaining
    flagged rows are grouped by their directed address pair and UTC minute
    when all three values are observed. Incomplete rows get separate incidents.
    With an active primary, legacy model signals describe incident evidence
    and the primary and behavioral signals determine additional membership.
    """
    _checkpoint(checkpoint, 0)
    observed = tuple(
        metadata[column].to_numpy(dtype=object, na_value=None) for column in _METADATA_COLUMNS
    )
    sources, destinations, windows, _ = observed
    signals = np.zeros((len(metadata), len(_SIGNALS)), dtype=bool)
    for column, signal in enumerate(_SIGNALS):
        if signal in flags:
            if len(flags[signal]) != len(metadata):
                raise ValueError(f"Signal {signal!r} must have one flag per flow.")
            signals[:, column] = flags[signal].fillna(False).to_numpy(dtype=bool)

    candidates = []
    anchored_rows = {}
    if events:
        groups, event_groups, event_links, anchored_rows = _behavioral_groups(
            sources, destinations, windows, events, checkpoint,
        )
        candidates.extend(
            (
                "behavioral", rows,
                sorted(event_groups[group], key=lambda event: event["event_id"]),
                sorted(event_links[group], key=lambda link: (link["source_event_id"], link["target_event_id"])),
            )
            for group, rows in groups.items()
        )

    membership_signals = signals[:, len(_LEGACY_MODEL_SIGNALS):] if "primary" in flags else signals
    endpoint_groups = defaultdict(list)
    for index, row in enumerate(np.flatnonzero(membership_signals.any(axis=1))):
        _checkpoint(checkpoint, index)
        if row in anchored_rows:
            continue
        key = (sources[row], destinations[row], windows[row])
        if None in key:
            candidates.append(("single_flow", [row], [], []))
        else:
            endpoint_groups[key].append(row)
    candidates.extend(("model_window", rows, [], []) for rows in endpoint_groups.values())

    summaries = []
    for index, (kind, rows, group_events, links) in enumerate(candidates):
        _checkpoint(checkpoint, index)
        order, summary = _summarize_group(
            kind, rows, group_events, links, observed, signals,
        )
        summaries.append((order, summary, rows))
    summaries.sort(key=lambda group: group[0])

    incidents, memberships = [], []
    for index, (_, summary, rows) in enumerate(summaries, start=1):
        _checkpoint(checkpoint, index - 1)
        incident_id = f"incident-{index:06d}"
        incidents.append({"incident_id": incident_id, **summary})
        memberships.extend((incident_id, int(row) + 1) for row in rows)
    return incidents, memberships
