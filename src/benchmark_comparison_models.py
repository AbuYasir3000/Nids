"""Fit the regression and neural-network baselines on training flows."""

import warnings

import numpy as np
from sklearn.exceptions import ConvergenceWarning
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LinearRegression
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits


MLP_PARAMETERS = {
    "hidden_layer_sizes": (64, 32, 16),
    "activation": "relu",
    "solver": "adam",
    "alpha": 0.0001,
    "batch_size": 512,
    "learning_rate_init": 0.001,
    "max_iter": 35,
    "early_stopping": False,
    "n_iter_no_change": 8,
    "tol": 0.0001,
    "random_state": 409,
}


def _pipeline(estimator):
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("model", estimator),
    ])


def train_comparison_models(train_values, train_attack):
    """Return the two comparison baselines and their training metadata.

    Linear regression fits ordinary least squares to benign=0 and attack=1.
    Its real-valued scores can fall outside [0, 1]. The benchmark treats scores
    at or above 0.5 as attack. Only training rows fit
    either pipeline, including both its imputer and its scaler.
    """
    labels = np.asarray(train_attack, dtype=bool)
    if not labels.any() or labels.all():
        raise ValueError("Comparison training requires both benign and attack flows.")
    regression = _pipeline(LinearRegression())
    batch_size = min(MLP_PARAMETERS["batch_size"], len(labels))
    parameters = {**MLP_PARAMETERS, "batch_size": batch_size}
    network = MLPClassifier(**parameters)
    neural_pipeline = _pipeline(network)

    with threadpool_limits(limits=1):
        regression.fit(train_values, labels.astype(float))
        with warnings.catch_warnings(record=True) as training_warnings:
            warnings.simplefilter("always", ConvergenceWarning)
            neural_pipeline.fit(train_values, labels)

    converged = True
    for warning in training_warnings:
        if issubclass(warning.category, ConvergenceWarning):
            converged = False
        else:
            warnings.warn_explicit(warning.message, warning.category, warning.filename, warning.lineno)
    preprocessing = {"imputer": "median", "scaler": "standard", "fit_split": "train"}
    return {
        "linear_regression": {
            "estimator": regression,
            "model": {
                "name": "LinearRegression",
                "parameters": regression.named_steps["model"].get_params(),
                "score_kind": "least_squares_score",
                "preprocessing": preprocessing.copy(),
            },
        },
        "deep_learning": {
            "estimator": neural_pipeline,
            "model": {
                "name": "MLPClassifier",
                "parameters": {
                    **parameters,
                    "hidden_layer_sizes": list(parameters["hidden_layer_sizes"]),
                },
                "score_kind": "attack_probability",
                "preprocessing": preprocessing.copy(),
                "iterations": network.n_iter_,
                "converged": converged,
            },
        },
    }
