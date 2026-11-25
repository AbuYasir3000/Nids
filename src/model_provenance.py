"""Record detector artifacts and settings used to evaluate a capture."""

import hashlib
import io
import json
import math
import platform
from functools import lru_cache
from importlib import metadata
from numbers import Integral, Real
from pathlib import Path, PureWindowsPath

import joblib

if __package__:
    from .cic_compat import CIC_ADAPTER_VERSION
    from .flow_contract import FLOW_CONTRACT_VERSION
    from .traffic_features import (
        PORT_DIVERSITY_THRESHOLD,
        TARGET_FLOOD_FLOW_THRESHOLD,
        TARGET_FLOOD_MAX_FORWARD_PACKETS,
        TARGET_FLOOD_UNANSWERED_SHARE,
    )
else:
    from cic_compat import CIC_ADAPTER_VERSION
    from flow_contract import FLOW_CONTRACT_VERSION
    from traffic_features import (
        PORT_DIVERSITY_THRESHOLD,
        TARGET_FLOOD_FLOW_THRESHOLD,
        TARGET_FLOOD_MAX_FORWARD_PACKETS,
        TARGET_FLOOD_UNANSWERED_SHARE,
    )


PROVENANCE_VERSION = 1
_CAPTURE_FORMATS = {"pcap", "pcapng", "pcap10"}
_SCHEMA_ATTRIBUTES = {
    "random_forest": "feature_columns",
    "isolation_forest": "if_feature_columns",
    "binary_classifier": "generalized_feature_columns",
}


def load_model_artifact(path: Path):
    """Read a locally installed model and fingerprint the bytes loaded by joblib."""
    payload = path.read_bytes()
    artifact = joblib.load(io.BytesIO(payload))
    feature_columns = artifact["feature_columns"]
    schema = json.dumps(list(feature_columns), ensure_ascii=False, separators=(",", ":"))
    return artifact, {
        "filename": path.name,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "feature_count": len(feature_columns),
        "feature_schema_sha256": hashlib.sha256(schema.encode("utf-8")).hexdigest(),
    }


@lru_cache(maxsize=None)
def _package_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def describe_detector(detector, *, source_format: str) -> dict:
    """Describe a completed analysis using loaded state and runtime metadata."""
    models = {}
    fingerprints = getattr(detector, "model_fingerprints", {})
    artifacts = getattr(detector, "model_artifacts", {})
    for signal, columns_attribute in _SCHEMA_ATTRIBUTES.items():
        if signal in fingerprints:
            models[signal] = fingerprints[signal].copy()
        elif signal in artifacts:
            columns = getattr(detector, columns_attribute, None)
            models[signal] = {
                "filename": PureWindowsPath(artifacts[signal]).name,
                "sha256": None,
                "feature_count": len(columns) if columns is not None else None,
                "feature_schema_sha256": None,
            }

    threshold_values = {
        "binary_classifier": getattr(detector, "generalized_threshold", None),
        "isolation_forest_offset": getattr(getattr(detector, "if_model", None), "offset_", None),
        "source_burst_flows_per_minute": getattr(detector, "source_burst_threshold", None),
        "multiport_unique_ports": PORT_DIVERSITY_THRESHOLD,
        "target_flood_flows_per_minute": TARGET_FLOOD_FLOW_THRESHOLD,
        "target_flood_unanswered_share": TARGET_FLOOD_UNANSWERED_SHARE,
        "target_flood_max_forward_packets": TARGET_FLOOD_MAX_FORWARD_PACKETS,
    }
    thresholds = {
        name: int(value) if isinstance(value, Integral) else float(value)
        for name, value in threshold_values.items()
        if isinstance(value, Real) and math.isfinite(value)
    }
    source = source_format.lower().lstrip(".")
    extractor = None
    if source in _CAPTURE_FORMATS:
        extractor = {
            "name": "CICFlowMeter",
            "version": _package_version("cicflowmeter"),
            "adapter_version": CIC_ADAPTER_VERSION,
        }
    return {
        "schema_version": PROVENANCE_VERSION,
        "flow_contract_version": FLOW_CONTRACT_VERSION,
        "source_format": source,
        "extractor": extractor,
        "models": models,
        "thresholds": thresholds,
        "runtime": {
            "python": platform.python_version(),
            "pandas": _package_version("pandas"),
            "scikit_learn": _package_version("scikit-learn"),
            "numpy": _package_version("numpy"),
            "joblib": _package_version("joblib"),
            "scapy": _package_version("scapy") if extractor is not None else None,
        },
    }
