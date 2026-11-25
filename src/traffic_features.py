from collections import Counter

import numpy as np
import pandas as pd

if __package__:
    from .flow_contract import normalize_packet_counts, parse_flow_timestamps
else:
    from flow_contract import normalize_packet_counts, parse_flow_timestamps


PORT_DIVERSITY_BENIGN_QUANTILE = 0.999
PORT_DIVERSITY_THRESHOLD = 54  # q99.9 of 176,985 benign CIC source-minute groups

# Unanswered-flow flood rule (SYN/UDP floods aimed at one target). These are
# development defaults, NOT calibrated on benign CIC data: the available CIC
# sample is down-sampled, so per-target counts cannot be calibrated from it.
TARGET_FLOOD_FLOW_THRESHOLD = 1000   # flows to one destination in one minute
TARGET_FLOOD_UNANSWERED_SHARE = 0.9  # share of those flows with no reply packet
# An "unanswered" flood flow is also tiny. Real conversations whose replies simply
# were not captured (one-direction captures) have many forward packets and are not counted.
TARGET_FLOOD_MAX_FORWARD_PACKETS = 2

_SOURCE_MINUTE = ["source_ip", "window_start"]
_TARGET_MINUTE = ["destination_ip", "window_start"]
_MISSING_IDENTIFIERS = {"", "-", "<na>", "n/a", "na", "nan", "nat", "none", "null", "unknown"}
_METADATA_ALIASES = {
    "source_ip": ("source ip", "source_ip", "src_ip", "src ip"),
    "destination_ip": ("destination ip", "destination_ip", "dst_ip", "dst ip"),
    "destination_port": ("destination port", "destination_port", "dst_port", "dst port"),
    "timestamp": ("timestamp",),
    "forward_packet_count": (
        "total fwd packets", "total forward packets", "tot_fwd_pkts",
        "forward_packet_count", "tot fwd pkts",
    ),
    "backward_packet_count": (
        "total backward packets", "total bwd packets", "tot_bwd_pkts",
        "backward_packet_count", "tot bwd pkts",
    ),
}


def behavioral_flow_metadata(data):
    """Resolve grouping keys and observed counts without model imputation."""
    if not isinstance(data, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame.")
    columns = {str(column).strip().casefold(): column for column in data.columns}
    resolved = {}
    for name, aliases in _METADATA_ALIASES.items():
        selected = next((columns[alias] for alias in aliases if alias in columns), None)
        resolved[name] = (
            data[selected]
            if selected is not None
            else pd.Series(pd.NA, index=data.index, dtype="string")
        )

    timestamp = parse_flow_timestamps(resolved["timestamp"])
    port = normalize_packet_counts(resolved["destination_port"])
    metadata = pd.DataFrame(
        {
            "timestamp": timestamp,
            "window_start": timestamp.dt.floor("min"),
            "destination_port": port.where(port.le(65535)).astype("Int64"),
            "forward_packet_count": normalize_packet_counts(resolved["forward_packet_count"]),
            "backward_packet_count": normalize_packet_counts(resolved["backward_packet_count"]),
        },
        index=data.index,
    )
    for name in ("source_ip", "destination_ip"):
        text = resolved[name].astype("string").str.strip()
        metadata[name] = text.mask(text.str.casefold().isin(_MISSING_IDENTIFIERS))
    return metadata


def target_flood_known_packet_counts(metadata, max_forward_packets=TARGET_FLOOD_MAX_FORWARD_PACKETS):
    """Return rows with the packet observations required by the rule."""
    known = metadata["backward_packet_count"].notna()
    if max_forward_packets is not None:
        known &= metadata["forward_packet_count"].notna()
    return known


def high_rate_multiport_flags(
    source_flows, unique_destination_ports, source_burst_threshold
):
    """Flag source-minute groups matching calibrated rate and port thresholds."""
    return (
        (np.asarray(source_flows) > source_burst_threshold)
        & (np.asarray(unique_destination_ports) > PORT_DIVERSITY_THRESHOLD)
    )


# Compatibility alias for older scripts. This rule does not establish a scan.
possible_port_scan_flags = high_rate_multiport_flags


def source_flows_per_minute(data, *, metadata=None):
    """Count rows per source IP and minute for batch scan-burst detection.

    Identifiers are used only to group flows. They are not passed to a
    classifier. A row without a usable source and timestamp contributes no
    grouping evidence and receives a count of zero.
    """
    context = behavioral_flow_metadata(data) if metadata is None else metadata
    counts = context.groupby(_SOURCE_MINUTE, sort=False)["source_ip"].transform("size")
    return counts.fillna(0).to_numpy(dtype=np.int64)


def source_minute_indicators(data, *, metadata=None):
    """Count distinct valid destination ports and IPs in each source minute."""
    context = behavioral_flow_metadata(data) if metadata is None else metadata
    valid = context[_SOURCE_MINUTE].notna().all(axis=1).to_numpy()
    counts = np.zeros((len(context), 2), dtype=np.int64)
    if valid.any():
        counts[valid] = context.loc[valid].groupby(_SOURCE_MINUTE, sort=False)[
            ["destination_port", "destination_ip"]
        ].transform("nunique").to_numpy(dtype=np.int64)
    return {
        "ports": counts[:, 0],
        "destinations": counts[:, 1],
    }


def source_minute_event_table(
    data, unique_destination_ports, unique_destination_ips, source_burst_threshold,
    *, metadata=None,
):
    """Deduplicate heuristic matches into source-IP/minute events."""
    context = behavioral_flow_metadata(data) if metadata is None else metadata
    if source_burst_threshold is None or context.empty:
        return pd.DataFrame()
    rows = context[[
        "source_ip", "timestamp", "window_start", "destination_ip", "destination_port",
    ]].assign(
        unique_destination_ports=np.asarray(unique_destination_ports),
        unique_destination_ips=np.asarray(unique_destination_ips),
    )
    records = []
    for (source_ip, window_start), group in rows.groupby(_SOURCE_MINUTE, sort=True):
        flow_count = int(len(group))
        unique_ports = int(group["unique_destination_ports"].max())
        unique_ips = int(group["unique_destination_ips"].max())
        source_burst = flow_count > int(source_burst_threshold)
        multiport = source_burst and unique_ports > PORT_DIVERSITY_THRESHOLD
        if not source_burst:
            continue
        destinations = [
            {"destination_ip": str(value), "flows": int(count)}
            for value, count in Counter(group["destination_ip"].dropna()).most_common(5)
        ]
        ports = [
            {"destination_port": str(value), "flows": int(count)}
            for value, count in Counter(group["destination_port"].dropna()).most_common(5)
        ]
        reasons = [
            f"{flow_count:,} source flows in this minute exceeded threshold "
            f"{int(source_burst_threshold):,}"
        ]
        if multiport:
            reasons.append(
                f"{unique_ports:,} unique destination ports exceeded threshold "
                f"{PORT_DIVERSITY_THRESHOLD}"
            )
        records.append({
            "event_id": f"{source_ip}|{pd.Timestamp(window_start).isoformat()}",
            "source_ip": str(source_ip),
            "window_start": pd.Timestamp(window_start).isoformat(),
            "window_end": (pd.Timestamp(window_start) + pd.Timedelta(minutes=1)).isoformat(),
            "last_observed_at": pd.Timestamp(group["timestamp"].max()).isoformat(),
            "flow_count": flow_count,
            "unique_destination_ports": unique_ports,
            "unique_destination_ips": unique_ips,
            "source_flow_threshold": int(source_burst_threshold),
            "destination_port_diversity_threshold": PORT_DIVERSITY_THRESHOLD,
            "top_destination_ips": destinations,
            "top_destination_ports": ports,
            "source_burst_rule": True,
            "high_rate_multiport_rule": bool(multiport),
            "classification": "High-rate multiport activity" if multiport else "High source-rate activity",
            "reasons": reasons,
        })
    return pd.DataFrame.from_records(records)


def target_flood_analysis(
    data,
    flow_threshold=TARGET_FLOOD_FLOW_THRESHOLD,
    unanswered_share=TARGET_FLOOD_UNANSWERED_SHARE,
    max_forward_packets=TARGET_FLOOD_MAX_FORWARD_PACKETS,
    *,
    metadata=None,
):
    """Flag destination-minute groups that receive a flood of unanswered flows.

    A group needs more than ``flow_threshold`` flows with known packet counts.
    The denominator for ``unanswered_share`` includes every destination-minute
    row, so an unknown count can never contribute to a rule match. A qualifying
    row has zero backward packets and between one and ``max_forward_packets``
    forward packets. Pass ``max_forward_packets=None`` to evaluate only the
    backward count. A match is a behavioral signal requiring review.

    Returns (flags, events): a boolean array aligned with ``data`` and a table
    with one row per flagged destination-minute.
    """
    context = behavioral_flow_metadata(data) if metadata is None else metadata
    flags = np.zeros(len(context), dtype=bool)
    known = target_flood_known_packet_counts(context, max_forward_packets)
    valid = context["destination_ip"].notna() & context["window_start"].notna()
    if not (valid & known).any():
        return flags, pd.DataFrame()
    no_reply = context["backward_packet_count"].eq(0)
    if max_forward_packets is not None:
        no_reply &= context["forward_packet_count"].between(1, max_forward_packets)

    rows = context[["source_ip", *_TARGET_MINUTE]].assign(
        known=known, unanswered=(known & no_reply).fillna(False),
    )
    grouped = rows.loc[valid].groupby(_TARGET_MINUTE, sort=False)
    stats = grouped.agg(
        flows=("unanswered", "size"),
        unanswered=("unanswered", "sum"),
        known_packet_count_flows=("known", "sum"),
        unique_sources=("source_ip", "nunique"),
    )
    stats["unanswered_share"] = stats["unanswered"] / stats["flows"]
    hit = stats.loc[
        (stats["known_packet_count_flows"] > flow_threshold)
        & (stats["unanswered_share"] >= unanswered_share)
    ]
    if hit.empty:
        return flags, pd.DataFrame()
    key = pd.MultiIndex.from_frame(rows.loc[valid, _TARGET_MINUTE])
    flags[np.flatnonzero(valid.to_numpy())] = key.isin(hit.index)
    events = hit.reset_index()
    events["window_start"] = events["window_start"].map(pd.Timestamp.isoformat)
    events["unknown_packet_count_flows"] = events["flows"] - events["known_packet_count_flows"]
    events["packet_count_coverage"] = events["known_packet_count_flows"] / events["flows"]
    events[["unanswered_share", "packet_count_coverage"]] = events[[
        "unanswered_share", "packet_count_coverage",
    ]].round(4)
    events["flow_threshold"] = int(flow_threshold)
    events["classification"] = "High-rate unanswered flows to one target (possible SYN/UDP flood)"
    return flags, events.sort_values("flows", ascending=False).reset_index(drop=True)
