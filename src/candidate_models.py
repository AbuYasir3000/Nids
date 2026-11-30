"""Define and fit the development candidates on the shared flow features."""

from dataclasses import dataclass

import numpy as np
from sklearn.base import BaseEstimator
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LinearRegression, LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler


@dataclass(frozen=True)
class Candidate:
    id: str
    estimator: BaseEstimator
    score_kind: str
    cohort: str = "all"
    default_threshold: float = 0.5
    comparison: str = ">="


def _median_pipeline(model, *, scale=False):
    steps = [("imputer", SimpleImputer(strategy="median"))]
    if scale:
        steps.extend([
            ("log1p", FunctionTransformer(np.log1p, feature_names_out="one-to-one")),
            ("scaler", StandardScaler()),
        ])
    return Pipeline([*steps, ("model", model)])


def build_candidates(seed: int) -> tuple[Candidate, ...]:
    """Build independent estimators with fixed settings and a shared seed."""
    forest = RandomForestClassifier(
        n_estimators=48, max_depth=14, min_samples_leaf=64, max_features="sqrt",
        bootstrap=True, max_samples=0.25, class_weight="balanced_subsample",
        n_jobs=1, random_state=seed,
    )
    isolation = IsolationForest(
        n_estimators=64, max_samples=2048, contamination="auto",
        n_jobs=1, random_state=seed,
    )
    logistic = LogisticRegression(solver="lbfgs", C=1.0, max_iter=200, random_state=seed)
    neural = MLPClassifier(
        hidden_layer_sizes=(32, 16), activation="relu", solver="adam", batch_size=2048,
        max_iter=16, n_iter_no_change=16, early_stopping=False, random_state=seed,
    )
    boosted = HistGradientBoostingClassifier(
        learning_rate=0.075, max_iter=80, max_leaf_nodes=15, max_depth=6,
        min_samples_leaf=80, max_bins=127, l2_regularization=1.0,
        early_stopping=False, random_state=seed,
    )
    always_benign = DummyClassifier(strategy="constant", constant=0, random_state=seed)
    return (
        Candidate("random_forest", _median_pipeline(forest), "attack_probability"),
        Candidate(
            "isolation_forest", _median_pipeline(isolation), "negative_isolation_forest_decision_function",
            cohort="benign", default_threshold=0.0, comparison=">",
        ),
        Candidate("linear_regression", _median_pipeline(LinearRegression(n_jobs=1), scale=True), "least_squares_score"),
        Candidate("logistic_regression", _median_pipeline(logistic, scale=True), "attack_probability"),
        Candidate("deep_learning", _median_pipeline(neural, scale=True), "attack_probability"),
        Candidate("boosted_trees", boosted, "attack_probability"),
        Candidate("always_benign", always_benign, "constant_zero", default_threshold=0.0, comparison=">"),
    )


def _describe_preprocessing(candidate):
    estimator = candidate.estimator
    if not isinstance(estimator, Pipeline):
        missing_values = "native" if isinstance(estimator, HistGradientBoostingClassifier) else "ignored"
        return {"fit_split": None, "missing_values": missing_values, "steps": []}

    imputer = estimator.named_steps["imputer"]
    steps = [{"kind": "median_imputation", "statistics": imputer.statistics_.tolist()}]
    if "scaler" in estimator.named_steps:
        scaler = estimator.named_steps["scaler"]
        steps.extend([
            {"kind": "log1p"},
            {"kind": "standard_scaling", "mean": scaler.mean_.tolist(), "scale": scaler.scale_.tolist()},
        ])
    return {"fit_split": "train", "missing_values": "imputed", "steps": steps}


def fit_candidate(candidate: Candidate, train_values: np.ndarray, train_targets: np.ndarray) -> dict:
    """Fit the estimator and its preprocessing on its declared training cohort."""
    if train_values.ndim != 2 or train_targets.shape != (len(train_values),):
        raise ValueError("Training features and binary targets must have matching rows.")
    if not np.isin(train_targets, (0, 1)).all():
        raise ValueError("Training targets must be binary, with benign=0 and attack=1.")
    benign = train_targets == 0
    if not benign.any() or (candidate.cohort == "all" and benign.all()):
        raise ValueError(f"Training targets do not cover the required cohort for {candidate.id}.")

    values = train_values[benign] if candidate.cohort == "benign" else train_values
    estimator = candidate.estimator
    if isinstance(estimator, Pipeline):
        if np.isnan(values).all(axis=0).any():
            raise ValueError(f"Training features for {candidate.id} include a column with no observed values.")
        model = estimator.named_steps["model"]
    else:
        model = estimator
    if candidate.cohort == "benign":
        estimator.fit(values)
        attack_count = 0
    else:
        estimator.fit(values, train_targets)
        attack_count = int((~benign).sum())

    parameters = {
        key: list(value) if isinstance(value, tuple) else value
        for key, value in model.get_params(deep=False).items()
    }
    details = {
        "fit_rows": len(values),
        "fit_targets": {"benign": len(values) - attack_count, "attack": attack_count},
        "estimator": type(model).__name__,
        "parameters": parameters,
        "preprocessing": _describe_preprocessing(candidate),
        "decision_rule": {
            "threshold": candidate.default_threshold, "comparison": candidate.comparison, "source": "fixed_reference",
        },
    }
    if hasattr(model, "n_iter_"):
        details["iterations"] = int(np.max(model.n_iter_))
    if isinstance(model, LinearRegression):
        details["rank"] = int(model.rank_)
    if isinstance(model, MLPClassifier):
        details["loss"] = float(model.loss_)
    return details


def attack_scores(candidate: Candidate, values: np.ndarray) -> np.ndarray:
    """Score every input row on the candidate's own scale, higher for attack."""
    estimator = candidate.estimator
    if candidate.score_kind == "attack_probability":
        positive = np.flatnonzero(estimator.classes_ == 1)
        if len(positive) != 1:
            raise ValueError("A candidate classifier must expose one attack class.")
        scores = estimator.predict_proba(values)[:, positive[0]]
    elif candidate.score_kind == "negative_isolation_forest_decision_function":
        scores = -estimator.decision_function(values)
    else:
        scores = estimator.predict(values)
    scores = np.asarray(scores, dtype=float)
    if scores.shape != (len(values),) or not np.isfinite(scores).all():
        raise ValueError(f"Candidate {candidate.id} must return one finite score per row.")
    return scores
