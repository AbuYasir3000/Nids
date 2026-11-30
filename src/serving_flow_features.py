"""Build the Phase 15 measurement vector for compatible uploaded flows."""

import numpy as np
import pandas as pd

from .pcap_converter import normalize_flow_columns
from .training_flow_contract import (
    CONTRACT,
    FEATURE_COLUMNS,
    MEASURED_FEATURES,
    SOURCE_ADAPTERS,
    _measurement_checks,
    _measurement_features,
)


_CIC_COLUMNS = SOURCE_ADAPTERS["cic-ids2017-generated-flows"]["input_features"]
_TO_CONTRACT = {header: name for name, header in _CIC_COLUMNS.items()}
_ENDPOINT_KEYS = {"source_ip", "destination_ip", "src_ip", "dst_ip"}
_REQUIRED_COLUMNS = {"Protocol", *_TO_CONTRACT}
_HEADER_KEYS = {
    header.casefold().replace(" ", "_")
    for adapter in SOURCE_ADAPTERS.values()
    for header in adapter["input_features"].values()
} | _ENDPOINT_KEYS | {"protocol"}


def _serving_header(header):
    key = str(header).strip().casefold().replace(" ", "_")
    base, _, suffix = key.rpartition(".")
    # Include duplicated headers so the normalizer can check their values.
    return key in _HEADER_KEYS or (base in _HEADER_KEYS and suffix.isascii() and suffix.isdecimal())


def _numeric_input(series):
    # Booleans and other nonnumeric objects must not become physical quantities.
    return series if series.dtype.kind in {"i", "u", "f"} else series.astype("string")


def _whole_extractor_duration(series):
    duration = pd.to_numeric(series, errors="coerce").to_numpy(dtype="float64", na_value=np.nan, copy=True)
    valid = np.isfinite(duration) & (duration >= 0) & (duration < 2**53)
    values = duration[valid]
    nearest = np.rint(values)
    # Remove rounding noise from seconds-to-microseconds conversion. The cap
    # is smaller than one nanosecond, so a real sub-microsecond value stays fractional.
    tolerance = np.minimum(2 * np.spacing(nearest), 0.0005)
    duration[valid] = np.where(np.abs(values - nearest) <= tolerance, nearest, values)
    return duration


def serving_flow_features(frame, *, converted_pcap=False):
    """Return the ordered measurements for eligible rows and a reason for each exclusion.

    Durations must already be in microseconds. The PCAP flag permits a small
    floating-point correction for durations normalized by the in-house extractor.
    Ground truth and uploader-supplied rate columns play no part in eligibility.
    """
    relevant = [_serving_header(header) for header in frame.columns]
    try:
        flows = normalize_flow_columns(frame.loc[:, relevant], convert_time_units=False)
    except ValueError:
        reasons = pd.Series("conflicting_columns", index=frame.index, dtype="string")
        return pd.DataFrame(index=frame.index[:0], columns=FEATURE_COLUMNS, dtype="float64"), reasons
    if not _REQUIRED_COLUMNS.issubset(flows.columns):
        reasons = pd.Series("missing_required_columns", index=frame.index, dtype="string")
        return pd.DataFrame(index=frame.index[:0], columns=FEATURE_COLUMNS, dtype="float64"), reasons

    measurements = flows[list(_TO_CONTRACT)].rename(columns=_TO_CONTRACT)
    measurements = measurements[list(MEASURED_FEATURES)].apply(_numeric_input)
    if converted_pcap:
        measurements["flow_duration_us"] = _whole_extractor_duration(measurements["flow_duration_us"])
    quantities, valid_fields, inconsistent = _measurement_checks(measurements)

    protocol = pd.to_numeric(_numeric_input(flows["Protocol"]), errors="coerce")
    has_ipv6 = np.zeros(len(flows), dtype=bool)
    for header in flows.columns:
        if header.casefold().replace(" ", "_") in _ENDPOINT_KEYS:
            observed = flows[header].astype("string").str.contains(":", regex=False, na=False)
            has_ipv6 |= observed.to_numpy(dtype=bool)
    reasons = pd.Series(
        np.select(
            [~protocol.isin(CONTRACT["required_protocol_numbers"]), has_ipv6, ~valid_fields.all(axis=1), inconsistent],
            ["unsupported_protocol", "unsupported_address_family", "invalid_features", "inconsistent_counters"],
            default="",
        ),
        index=frame.index,
        dtype="string",
    )
    eligible = _measurement_features(quantities.loc[reasons.eq("")])
    return eligible.loc[:, list(FEATURE_COLUMNS)], reasons
