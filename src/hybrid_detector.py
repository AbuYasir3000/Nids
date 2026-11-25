from copy import copy
import os
from pathlib import Path

import numpy as np
import pandas as pd

try:
    from .detection_policy import read_threshold_calibration
    from .flow_contract import PACKET_COUNT_FEATURES, normalize_flow_labels, normalize_packet_counts
    from .model_provenance import load_model_artifact
    from .traffic_features import (
        behavioral_flow_metadata, high_rate_multiport_flags, source_flows_per_minute,
        source_minute_indicators as _source_minute_indicators, target_flood_analysis,
    )
except ImportError:
    from detection_policy import read_threshold_calibration
    from flow_contract import PACKET_COUNT_FEATURES, normalize_flow_labels, normalize_packet_counts
    from model_provenance import load_model_artifact
    from traffic_features import (
        behavioral_flow_metadata, high_rate_multiport_flags, source_flows_per_minute,
        source_minute_indicators as _source_minute_indicators, target_flood_analysis,
    )

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = Path(os.getenv("NETRA_MODEL_DIR") or PROJECT_ROOT / "models").expanduser()

# Prefer the newest retrained Random Forest when present: v3 (adds UDPLag), then
# v2 (adds a scan capture), then the original. Delete or rename the v3/v2 files
# to fall back to an older model.
def _pick_rf_path():
    for name in ("random_forest_v3.joblib", "random_forest_v2.joblib"):
        if (MODEL_DIR / name).exists():
            return MODEL_DIR / name
    return MODEL_DIR / "random_forest.joblib"


RF_PATH = _pick_rf_path()
IF_PATH = MODEL_DIR / "isolation_forest.joblib"
GENERALIZED_PATH = MODEL_DIR / "novel_attack_generalizer.joblib"


class FlowFeatureInputError(ValueError):
    """Required model features are missing or unusable in the input capture."""


class HybridNIDS:
    def __init__(self, load_models: bool = True, *, rf_path: Path | None = None):
        # Initialize model attributes to None; they will be loaded on demand.
        self.rf_model = None
        self.if_model = None
        self.if_scaler = None
        self.generalized_model = None
        self.generalized_imputer = None
        self.feature_columns = []
        self.if_feature_columns = []
        self.medians = pd.Series()
        self.if_medians = pd.Series()
        self.generalized_feature_columns = []
        self.generalized_threshold = None
        self.source_burst_threshold = None
        self.model_artifacts = {}
        self.model_fingerprints = {}
        self.threshold_calibration = {}

        if load_models:
            self._load_models(rf_path)

    def _load_random_forest(self, path):
        rf_data, rf_fingerprint = load_model_artifact(path)
        self.rf_model = rf_data["model"]
        self.feature_columns = rf_data["feature_columns"]
        self.medians = pd.Series(rf_data["medians"])
        self._validate_artifact_schema("Random Forest", self.feature_columns)
        self._validate_feature_count("Random Forest", self.rf_model, self.feature_columns)
        self.model_artifacts["random_forest"] = path.name
        self.model_fingerprints["random_forest"] = rf_fingerprint

    def with_random_forest(self, path):
        """Create a detector with a different forest and the same auxiliary models."""
        candidate = copy(self)
        candidate.model_artifacts = self.model_artifacts.copy()
        candidate.model_fingerprints = self.model_fingerprints.copy()
        candidate._load_random_forest(Path(path))
        if list(candidate.feature_columns) != list(self.feature_columns):
            raise ValueError("Random Forest feature order differs from the active schema.")
        medians = self._checked_medians(candidate.feature_columns, candidate.medians, "Random Forest")
        probe = medians.to_frame().T.astype("float32")
        if candidate._random_forest_labels(probe).isna().any():
            raise ValueError("Random Forest artifact did not produce a valid class label.")
        return candidate

    def _load_models(self, rf_path=None):
        """Load the selected forest and the existing auxiliary model artifacts."""
        rf_path = Path(rf_path) if rf_path is not None else RF_PATH
        if not rf_path.exists():
            raise FileNotFoundError(f"Random Forest not found: {rf_path}")
        if not IF_PATH.exists():
            raise FileNotFoundError(f"Isolation Forest not found: {IF_PATH}")

        print("Loading Random Forest...")
        self._load_random_forest(rf_path)

        print("Loading Isolation Forest...")
        if_data, if_fingerprint = load_model_artifact(IF_PATH)
        self.if_model = if_data["model"]
        self.if_scaler = if_data["scaler"]
        self.if_feature_columns = list(if_data["feature_columns"])
        self.if_medians = pd.Series(if_data["medians"])
        self._validate_artifact_schema("Isolation Forest", self.if_feature_columns)
        self._validate_feature_count("Isolation Forest scaler", self.if_scaler, self.if_feature_columns)
        self._validate_feature_count("Isolation Forest", self.if_model, self.if_feature_columns)
        if self.if_feature_columns != list(self.feature_columns):
            raise ValueError(
                "Isolation Forest feature order differs from Random Forest; "
                "separate feature alignment is required."
            )
        self.model_artifacts["isolation_forest"] = IF_PATH.name
        self.model_fingerprints["isolation_forest"] = if_fingerprint

        # Load optional generalized cross‑capture attack model
        if GENERALIZED_PATH.exists():
            print("Loading cross-capture attack model...")
            generalized_data, generalized_fingerprint = load_model_artifact(GENERALIZED_PATH)
            self.generalized_model = generalized_data["model"]
            self.generalized_imputer = generalized_data["imputer"]
            self.generalized_feature_columns = list(generalized_data["feature_columns"])
            self._validate_artifact_schema(
                "Learned binary classifier", self.generalized_feature_columns
            )
            self._validate_feature_count(
                "Learned binary classifier", self.generalized_model, self.generalized_feature_columns,
            )
            self._validate_feature_count(
                "Learned binary classifier imputer", self.generalized_imputer, self.generalized_feature_columns,
            )
            self.generalized_threshold = float(generalized_data["decision_threshold"])
            burst_threshold = generalized_data.get("source_burst_threshold")
            self.source_burst_threshold = (
                int(burst_threshold) if burst_threshold is not None else None
            )
            self.model_artifacts["binary_classifier"] = GENERALIZED_PATH.name
            self.model_fingerprints["binary_classifier"] = generalized_fingerprint
            self.threshold_calibration = read_threshold_calibration(generalized_data)

        print("Hybrid NIDS loaded successfully.")

    @property
    def generalized_model_ready(self):
        return (
            self.generalized_model is not None
            and self.generalized_threshold is not None
        )

    @staticmethod
    def _as_frame(data):
        if isinstance(data, dict):
            data = pd.DataFrame([data])
        elif isinstance(data, pd.Series):
            data = data.to_frame().T
        elif not isinstance(data, pd.DataFrame):
            raise TypeError("Input must be a dict, Series, or DataFrame.")
        data = data.copy()
        data.columns = data.columns.astype(str).str.strip()
        if data.columns.duplicated().any():
            duplicates = data.columns[data.columns.duplicated()].tolist()
            raise ValueError(f"Duplicate input feature columns: {duplicates}")
        return data

    @staticmethod
    def _validate_artifact_schema(name, feature_columns):
        normalized = [str(column).strip() for column in feature_columns]
        if normalized != list(feature_columns) or len(normalized) != len(set(normalized)):
            raise ValueError(f"{name} artifact has invalid or duplicate feature names.")
        forbidden = {
            "label", "flow id", "source ip", "destination ip", "timestamp",
        }
        leaked = [column for column in normalized if column.casefold() in forbidden]
        if leaked:
            raise ValueError(f"{name} artifact includes target/identifier features: {leaked}")

    @staticmethod
    def _positive_class_probability(model, features):
        """Return probability for the learned ATTACK class (label 1).

        Never assume that the positive class is in probability column 1: the
        order is defined by ``model.classes_`` and can differ across estimators.
        """
        if not hasattr(model, "predict_proba"):
            raise TypeError("Learned binary classifier must implement predict_proba().")
        classes = np.asarray(getattr(model, "classes_", []))
        positive_indices = [
            index for index, label in enumerate(classes)
            if str(label).strip().casefold() in {"1", "attack", "true"}
        ]
        if len(positive_indices) != 1:
            raise ValueError(
                "Cannot identify the learned ATTACK class in classifier classes_ "
                f"{classes.tolist()}. Expected exactly one class labeled 1/ATTACK."
            )
        probabilities = np.asarray(model.predict_proba(features))
        if probabilities.ndim != 2 or probabilities.shape[1] != len(classes):
            raise ValueError(
                "Classifier probability output does not match its classes_ schema."
            )
        return probabilities[:, positive_indices[0]]

    @staticmethod
    def _validate_feature_count(name, component, feature_columns):
        count = getattr(component, "n_features_in_", len(feature_columns))
        if int(count) != len(feature_columns):
            raise ValueError(
                f"{name} expects {count} features but its artifact schema lists "
                f"{len(feature_columns)}."
            )

    @staticmethod
    def _checked_medians(feature_columns, medians, model_name):
        saved_medians = pd.Series(medians).reindex(feature_columns)
        valid = np.abs(saved_medians.to_numpy(dtype=float)) <= float(np.finfo(np.float32).max)
        invalid_medians = saved_medians.index[~valid].tolist()
        if invalid_medians:
            raise ValueError(f"{model_name} artifact has no finite training medians for: {invalid_medians}")
        return saved_medians

    @staticmethod
    def _prepare_named_features(data, feature_columns, medians, model_name):
        missing = [column for column in feature_columns if column not in data.columns]
        if missing:
            raise FlowFeatureInputError(
                f"{model_name} input is missing required features: {missing}"
            )
        raw = data.loc[:, feature_columns].apply(pd.to_numeric, errors="coerce")
        for column in PACKET_COUNT_FEATURES:
            if column in raw.columns:
                raw[column] = normalize_packet_counts(data[column])
        max_model_value = float(np.finfo(np.float32).max)
        raw = raw.where(raw.ge(-max_model_value) & raw.le(max_model_value))
        all_missing = raw.columns[raw.isna().all()].tolist()
        if all_missing:
            raise FlowFeatureInputError(
                f"{model_name} input features contain no usable numeric values: "
                f"{all_missing}"
            )
        saved_medians = HybridNIDS._checked_medians(feature_columns, medians, model_name)
        imputed_counts = raw.isna().sum(axis=1).to_numpy()
        return raw.fillna(saved_medians).astype("float32"), imputed_counts

    def prepare_features(self, data):
        """Align incoming numeric flow data to the Random Forest schema."""
        data = self._as_frame(data)
        features, _ = self._prepare_named_features(
            data, self.feature_columns, self.medians, "Random Forest"
        )
        return features

    def _random_forest_labels(self, features):
        return normalize_flow_labels(pd.Series(self.rf_model.predict(features), index=features.index))

    def predict_random_forest(self, data):
        """Score only the Random Forest on input flows using its saved medians."""
        return self._random_forest_labels(self.prepare_features(data))

    def predict(self, data):
        """Return known-class, anomaly, and optional generalized attack signals."""
        original = self._as_frame(data)
        X, imputed_feature_count = self._prepare_named_features(
            original, self.feature_columns, self.medians, "Random Forest"
        )

        rf_predictions = self._random_forest_labels(X).reset_index(drop=True)
        if_features, _ = self._prepare_named_features(
            original, self.if_feature_columns, self.if_medians, "Isolation Forest"
        )
        X_scaled = self.if_scaler.transform(if_features)
        if_predictions = self.if_model.predict(X_scaled)
        anomaly_scores = self.if_model.decision_function(X_scaled)

        is_anomaly = if_predictions == -1
        metadata = behavioral_flow_metadata(original)
        source_counts = source_flows_per_minute(original, metadata=metadata)
        results = pd.DataFrame({
            "predicted_class": rf_predictions,
            "is_anomaly": is_anomaly,
            "anomaly_score": anomaly_scores,
            "imputed_feature_count": imputed_feature_count,
        })

        # Keep flow context alongside model results. Row identifiers are stable
        # within this capture and avoid inventing network identifiers.
        metadata_aliases = {
            "flow_id": ("Flow ID", "flow_id"),
            "source_port": ("Source Port", "src_port"),
            "protocol": ("Protocol", "protocol"),
        }
        results["flow_identifier"] = [f"flow-{index + 1:06d}" for index in range(len(original))]
        for output_column, candidates in metadata_aliases.items():
            source_column = next((name for name in candidates if name in original.columns), None)
            if source_column is not None:
                results[output_column] = original[source_column].reset_index(drop=True)
        if "flow_id" in results.columns:
            results["flow_identifier"] = results["flow_id"].fillna(results["flow_identifier"])

        for field in (
            "source_ip", "destination_ip", "destination_port",
            "forward_packet_count", "backward_packet_count",
        ):
            results[field] = metadata[field].reset_index(drop=True)
        results["timestamp"] = [
            timestamp.isoformat() if pd.notna(timestamp) else None
            for timestamp in metadata["timestamp"]
        ]
        if "Flow Duration" in original.columns:
            duration = pd.to_numeric(original["Flow Duration"], errors="coerce")
            results["flow_duration_us"] = duration.where(
                np.isfinite(duration) & duration.ge(0)
            ).reset_index(drop=True)

        behavior = _source_minute_indicators(original, metadata=metadata)
        results["unique_destination_ports_per_source_minute"] = behavior["ports"]
        results["unique_destination_ips_per_source_minute"] = behavior["destinations"]
        if self.source_burst_threshold is not None:
            is_source_burst_alert = source_counts > self.source_burst_threshold
            is_high_rate_multiport = high_rate_multiport_flags(
                source_counts, behavior["ports"], self.source_burst_threshold
            )
        else:
            is_source_burst_alert = np.zeros(len(X), dtype=bool)
            is_high_rate_multiport = np.zeros(len(X), dtype=bool)
        results["is_high_rate_multiport_activity"] = is_high_rate_multiport
        is_target_flood, _ = target_flood_analysis(original, metadata=metadata)
        results["is_target_flood_activity"] = is_target_flood

        if self.generalized_model is not None:
            general_features, _ = self._prepare_named_features(
                original,
                self.generalized_feature_columns,
                pd.Series(self.generalized_imputer.statistics_, index=self.generalized_feature_columns),
                "Learned binary classifier",
            )
            general_features = self.generalized_imputer.transform(
                general_features
            ).astype("float32")
            attack_probability = self._positive_class_probability(
                self.generalized_model, general_features
            )
            is_model_generalized_attack = (
                attack_probability > self.generalized_threshold
            )
            # Keep a learned attack prediction separate from the source-rate
            # heuristic. A busy source is only a behavioral signal; it is not
            # enough to label every flow in its time window as an attack.
            is_generalized_attack = is_model_generalized_attack
        else:
            attack_probability = np.full(len(X), np.nan, dtype="float32")
            is_model_generalized_attack = np.zeros(len(X), dtype=bool)
            is_generalized_attack = np.zeros(len(X), dtype=bool)

        known_attack = rf_predictions.ne("BENIGN").fillna(False).to_numpy(dtype=bool)
        results["generalized_attack_probability"] = attack_probability
        results["binary_classifier_score"] = attack_probability
        results["binary_classifier_result"] = np.select(
            [is_model_generalized_attack], ["ATTACK"], default="BENIGN"
        ) if self.generalized_model is not None else np.full(len(X), "UNAVAILABLE", dtype=object)
        results["is_binary_classifier_attack"] = is_model_generalized_attack
        results["source_flows_per_minute"] = source_counts
        results["is_model_generalized_attack"] = is_model_generalized_attack
        results["is_source_burst_alert"] = is_source_burst_alert
        results["is_generalized_attack"] = is_generalized_attack
        results["behavioral_indicators"] = [
            "; ".join(
                indicator for indicator, condition in (
                    ("high destination-port diversity", is_high_rate_multiport[index]),
                    ("high source flow rate", is_source_burst_alert[index]),
                    ("flood of unanswered flows to one target", is_target_flood[index]),
                    ("multiple destination ports in source-minute window", behavior["ports"][index] > 1),
                    ("multiple destination IPs in source-minute window", behavior["destinations"][index] > 1),
                ) if condition
            ) or "none"
            for index in range(len(X))
        ]
        results["decision_label"] = np.select(
            [known_attack, is_model_generalized_attack, is_high_rate_multiport, is_source_burst_alert, is_target_flood, is_anomaly],
            [
                np.array([f"Known attack: {name}" for name in rf_predictions], dtype=object),
                "Suspicious - binary attack signal; family unknown",
                "Behavioral signal - high-rate multiport activity",
                "Behavioral signal - high source flow rate",
                "Behavioral signal - flood of unanswered flows to one target",
                "Anomalous - attack type unknown",
            ],
            default="Insufficient evidence",
        )
        results["decision_explanation"] = np.select(
            [known_attack, is_model_generalized_attack, is_high_rate_multiport, is_source_burst_alert, is_target_flood, is_anomaly],
            [
                "Random Forest predicted a supported non-benign class.",
                "The calibrated binary classifier exceeded its saved decision threshold.",
                "Source rate and destination-port diversity exceeded a CIC-calibrated heuristic; not a model prediction.",
                "Source flows per minute exceeded a CIC-calibrated heuristic; not a model prediction.",
                "More than 1,000 flows to one target had observed packet counts, and at least 90% of the minute’s flows had only one or two forward packets and no recorded reply.",
                "Isolation Forest flagged this flow; no attack family is inferred.",
            ],
            default="No configured model or calibrated rule flagged this flow.",
        )
        results["severity"] = np.select(
            [known_attack | is_model_generalized_attack, is_source_burst_alert | is_target_flood, is_anomaly],
            ["high", "medium", "low"],
            default="none",
        )
        results["hybrid_status"] = results["decision_label"]
        return results


def main():
    detector = HybridNIDS()
    data_file = PROJECT_ROOT / "data" / "processed" / "cicids2017_cleaned.csv"
    print("\nLoading 5 sample flows...")
    sample = pd.read_csv(data_file, nrows=5, low_memory=False)
    actual_labels = sample["Label"].astype(str).tolist()
    results = detector.predict(sample)
    results.insert(0, "actual_class_for_demo", actual_labels)
    print("\nHybrid detection results:")
    print(results.to_string(index=False))


if __name__ == "__main__":
    main()
