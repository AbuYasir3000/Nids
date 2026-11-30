"""Compare the captured primary decision and locked research candidates on shared rows."""

from contextlib import nullcontext
import logging

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from .capture_model_comparison import accuracy_metrics
from .flow_contract import normalize_flow_labels
from .model_comparison_benchmark import COMPARISON_MODEL_LABELS, LEGACY_PRIMARY_ID


_CHUNK_ROWS = 8192
_LEGACY_SIGNALS = ("random_forest", "binary_classifier", "isolation_forest")
_LOGGER = logging.getLogger(__name__)


def _candidate_model(identity, *, role="candidate"):
    candidate_id = identity["candidate_id"]
    return {
        "id": candidate_id, "label": COMPARISON_MODEL_LABELS[candidate_id], "role": role,
        "artifact_sha256": identity["sha256"], "score_kind": identity["score_kind"],
        "cutoff": {"comparison": identity["comparison"], "threshold": identity["cutoff"], "source": "phase18_calibration"},
    }


def _legacy_primary(detector, policy):
    artifacts = detector["models"]
    components = []
    for signal_id in _LEGACY_SIGNALS:
        signal = policy["signals"][signal_id]
        for condition in signal["conditions"]:
            components.append({
                "id": signal_id, "comparison": condition["operator"],
                "threshold": condition["value"], "rule": signal["threshold_summary"],
            })
    return {
        "id": LEGACY_PRIMARY_ID, "label": COMPARISON_MODEL_LABELS[LEGACY_PRIMARY_ID], "role": "primary",
        "artifact_sha256": artifacts.get("random_forest", {}).get("sha256"), "artifacts": artifacts,
        "score_kind": "deployed_model_alert_union",
        "cutoff": {"comparison": None, "threshold": None, "source": "deployed_policy",
                   "version": policy["version"], "sha256": policy["sha256"], "components": components},
    }


def _unavailable(model, reason):
    return {**model, "status": "unavailable", "metrics": None, "predictions": None, "reason": reason}


def _scored(model, decisions, actual):
    attack = int(decisions.sum())
    return {**model, "status": "scored", "metrics": accuracy_metrics(actual, decisions) if actual is not None else None,
            "predictions": {"attack": attack, "benign": len(decisions) - attack}}


class ResearchComparison:
    def __init__(self, catalog, research_directory):
        self.catalog = catalog
        self.research_directory = research_directory

    def _compare_candidate(self, model, features, actual, checkpoint):
        if checkpoint is not None:
            checkpoint("comparing_models")
        candidate_id = model["id"]
        try:
            bundle = self.catalog.load_for_comparison(candidate_id, self.research_directory)
        except FileNotFoundError:
            return _unavailable(model, "The verified research artifact is missing from the server.")
        except Exception:
            _LOGGER.exception("Could not verify comparison artifact %s.", candidate_id)
            return _unavailable(model, "The research artifact could not be verified or loaded.")

        decisions = np.empty(len(features), dtype=bool)
        cutoff = model["cutoff"]["threshold"]
        for start in range(0, len(features), _CHUNK_ROWS):
            if checkpoint is not None:
                checkpoint("comparing_models")
            stop = min(start + _CHUNK_ROWS, len(features))
            batch = features.iloc[start:stop]
            try:
                scores = bundle.score(batch)
                if not scores.index.equals(batch.index) or not np.isfinite(scores.to_numpy(dtype=float)).all():
                    raise ValueError("Scores must be finite and preserve the candidate's input rows.")
                decisions[start:stop] = scores.gt(cutoff).to_numpy(dtype=bool)
            except Exception:
                _LOGGER.exception("Could not score the shared capture population with %s.", candidate_id)
                return _unavailable(model, "The research model could not score the complete eligible population.")
        return _scored(model, pd.Series(decisions, index=features.index), actual)

    def compare(self, features, exclusions, labels, *, capture, primary_flags, primary_identity, detector, policy,
                checkpoint=None):
        eligible = len(features)
        actual = normalize_flow_labels(labels.reindex(features.index)).ne("BENIGN") if labels is not None else None
        label_count = int(actual.notna().sum()) if actual is not None else 0
        attack_count = int(actual.sum()) if label_count else 0
        if not label_count:
            actual = None
        population = {
            "id": capture["sha256"], "label": capture["filename"], "format": capture["format"],
            "analysis_id": capture.get("analysis_id"),
            "split": "uploaded_capture", "recording_groups": [], "sha256": capture["sha256"],
            "total_rows": len(exclusions), "eligible_rows": eligible, "labeled_rows": label_count,
            "benign_rows": label_count - attack_count, "attack_rows": attack_count,
            "feature_contract_sha256": self.catalog.fingerprints["contract_sha256"],
            "exclusions": {reason: int(count) for reason, count in exclusions[exclusions.ne("")].value_counts().items()},
        }
        primary = _legacy_primary(detector, policy) if primary_identity is None else _candidate_model(primary_identity, role="primary")
        primary_decisions = primary_flags.reindex(features.index)
        no_eligible = "The capture has no flows compatible with the shared feature contract."
        if not eligible:
            primary = _unavailable(primary, no_eligible)
        elif primary_decisions.isna().any():
            primary = _unavailable(primary, "The primary decision is missing for part of the shared population.")
        else:
            primary = _scored(primary, primary_decisions, actual)
        models = [primary]
        baseline_id = self.catalog.protocol["calibration"]["baseline_id"]
        with threadpool_limits(limits=1) if eligible else nullcontext():
            for model_id in COMPARISON_MODEL_LABELS:
                if model_id in {LEGACY_PRIMARY_ID, primary["id"]}:
                    continue
                model = _candidate_model(self.catalog.identity(model_id), role="baseline" if model_id == baseline_id else "candidate")
                models.append(self._compare_candidate(model, features, actual, checkpoint) if eligible else _unavailable(model, no_eligible))
        return {
            "schema_version": 1, "scope": "upload", "status": "available", "population": population,
            "models": models, "reference_sha256": self.catalog.fingerprints["selection_sha256"],
            "note": "Each model uses the same eligible flows. Accuracy uses the labeled subset; prediction counts use all eligible flows.",
        }
