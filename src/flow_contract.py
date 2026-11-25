"""Shared interpretation of capture timestamps and traffic class labels."""

import re

import numpy as np
import pandas as pd
from pandas.api.types import is_datetime64_any_dtype


FLOW_CONTRACT_VERSION = 2

# The original CIC-IDS2017 capture files use day/month/year. For example,
# Monday-WorkingHours starts with 03/07/2017 and Tuesday starts with 4/7/2017.
_CIC_DATE = re.compile(r"^([0-9]{1,2})/([0-9]{1,2})/([0-9]{4})(?=[Tt\s])")
_TIMESTAMP = re.compile(
    r"[0-9]{4}(?P<sep>[-/])[0-9]{1,2}(?P=sep)[0-9]{1,2}"
    r"[Tt ][0-9]{1,2}:[0-9]{1,2}(?::[0-9]{1,2}(?:\.[0-9]{1,9})?)?"
    r"(?:Z|[+-][0-9]{2}(?::?[0-9]{2})?)?"
)
_UTC_SUFFIX = re.compile(r"\s*(?:Z|UTC|GMT)$", re.IGNORECASE)
_OFFSET_SPACING = re.compile(r"\s+([+-][0-9]{2}(?::?[0-9]{2})?)$")
_CLOCK_12H = re.compile(
    r"[Tt ](1[0-2]|0?[1-9])(:[0-9]{1,2}(?::[0-9]{1,2}(?:\.[0-9]{1,9})?)?)"
    r"\s*([AP]M)(?=\s*(?:Z|UTC|GMT|[+-][0-9]{2}(?::?[0-9]{2})?)?$)",
    re.IGNORECASE,
)
# The limits leave room for the start and exclusive end of a minute window.
_TIMESTAMP_MIN = pd.Timestamp.min.ceil("min").tz_localize("UTC")
_TIMESTAMP_END = pd.Timestamp.max.floor("min").tz_localize("UTC")

_CANONICAL_LABELS = {
    label.casefold(): label
    for label in (
        "BENIGN",
        "ATTACK",
        "Bot",
        "DDoS",
        "DoS GoldenEye",
        "DoS Hulk",
        "DoS Slowhttptest",
        "DoS slowloris",
        "FTP-Patator",
        "Heartbleed",
        "Infiltration",
        "PortScan",
        "SSH-Patator",
        "UDP-lag",
        "WebDDoS",
    )
}
_WEB_ATTACK_LABELS = {
    "brute force": "Web Attack – Brute Force",
    "sql injection": "Web Attack – Sql Injection",
    "xss": "Web Attack – XSS",
}
# Existing CIC exports include a bare Windows-1252 dash (U+0096 when read as
# Latin-1), replacement characters, and common garbled UTF-8 dash sequences.
_WEB_ATTACK = re.compile(
    r"^web attack(?:\s|[-–—−\x96\ufffd]|â[\x80€][\x93\x94“”]|â)+"
    r"(brute force|sql injection|xss)$",
    re.IGNORECASE,
)
_MISSING_LABELS = {
    "", "<na>", "na", "n/a", "nan", "nat", "none", "null",
    "unknown", "unlabeled", "unlabelled", "?", "-",
}
PACKET_COUNT_FEATURES = ("Total Fwd Packets", "Total Backward Packets")


def normalize_packet_counts(values):
    """Keep finite, nonnegative whole counts and mark other values unknown."""
    if values.dtype.kind not in {"i", "u", "f"}:
        # Parsing strings also rejects booleans instead of counting True as one.
        values = pd.to_numeric(values.astype("string"), errors="coerce")
    counts = values.astype("Float64")
    valid = np.isfinite(counts) & counts.ge(0) & counts.mod(1).eq(0)
    return counts.where(valid)


def read_flow_csv(path, **kwargs) -> pd.DataFrame:
    """Read UTF-8 CSVs and older CIC exports with single-byte labels."""
    for encoding in ("utf-8", "cp1252"):
        try:
            return pd.read_csv(path, encoding=encoding, **kwargs)
        except UnicodeDecodeError:
            continue
    return pd.read_csv(path, encoding="latin-1", **kwargs)


def _replace_12_hour_clock(match):
    hour, remainder, period = match.groups()
    return f" {int(hour) % 12 + (12 if period.upper() == 'PM' else 0):02d}{remainder}"


def parse_flow_timestamps(values) -> pd.Series:
    """Return UTC timestamps on the original row index.

    Accept year-first timestamps and the CIC day/month/year format. A clock
    time is required for string input so a date alone cannot imply a traffic
    window at midnight. Offset-free values are interpreted as UTC. Invalid,
    out-of-range, and unitless numeric values are returned as NaT.
    """
    series = pd.Series(values)
    if not is_datetime64_any_dtype(series.dtype):
        text = series.astype("string").str.strip()
        text = text.str.replace(_CIC_DATE, r"\3-\2-\1", regex=True)
        text = text.str.replace(_CLOCK_12H, _replace_12_hour_clock, regex=True)
        text = text.str.replace(_UTC_SUFFIX, "Z", regex=True)
        text = text.str.replace(_OFFSET_SPACING, r"\1", regex=True)
        text = text.where(text.str.fullmatch(_TIMESTAMP, na=False))
        series = text.str.replace("t", "T", regex=False)
    parsed = pd.to_datetime(series, format="ISO8601", errors="coerce", utc=True)
    bounded = parsed.where(parsed.ge(_TIMESTAMP_MIN) & parsed.lt(_TIMESTAMP_END))
    return bounded.astype("datetime64[ns, UTC]")


def normalize_flow_labels(values) -> pd.Series:
    """Canonicalize known classes, clear exact placeholders, and keep other names."""
    labels = pd.Series(values, dtype="string").str.strip()
    folded = labels.str.casefold().str.replace(r"\s+", " ", regex=True)
    labels = labels.mask(folded.isin(_MISSING_LABELS))
    canonical = folded.map(_CANONICAL_LABELS)
    web_attacks = folded.str.extract(_WEB_ATTACK, expand=False).map(_WEB_ATTACK_LABELS)
    return canonical.fillna(web_attacks).astype("string").fillna(labels)
