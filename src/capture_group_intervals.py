"""Estimate paired metric uncertainty by resampling whole capture groups."""

from collections.abc import Mapping
from numbers import Integral, Real

import numpy as np


def _integer(value, minimum=1):
    return isinstance(value, Integral) and not isinstance(value, bool) and value >= minimum


def _fraction(value):
    return isinstance(value, Real) and not isinstance(value, bool) and 0 <= value <= 1


def _read_settings(settings):
    if not isinstance(settings, Mapping):
        raise ValueError("Capture group bootstrap settings must be a mapping.")
    integer_keys = (
        "draws", "seed", "minimum_groups",
        "minimum_benign_bearing_groups", "minimum_attack_bearing_groups",
    )
    for name in integer_keys:
        if not _integer(settings.get(name), 0 if name == "seed" else 1):
            raise ValueError(f"Invalid capture group bootstrap setting {name!r}.")
    quantiles = settings.get("interval")
    if (
        not isinstance(quantiles, (list, tuple)) or len(quantiles) != 2
        or not all(_fraction(value) for value in quantiles) or quantiles[0] >= quantiles[1]
    ):
        raise ValueError("Capture group bootstrap interval needs two ascending quantiles.")
    valid_share = settings.get("minimum_valid_draw_share")
    if not _fraction(valid_share) or valid_share == 0:
        raise ValueError("Capture group bootstrap minimum valid draw share must be in (0, 1].")
    return (
        *(int(settings[key]) for key in integer_keys),
        tuple(float(value) for value in quantiles),
        float(valid_share),
    )


def _confusion_counts(value, group):
    try:
        counts = tuple(value)
    except TypeError as error:
        raise ValueError(f"Expected TN, FP, FN, TP counts for capture group {group!r}.") from error
    if len(counts) != 4 or not all(_integer(count, 0) for count in counts):
        raise ValueError(f"Expected four nonnegative integer counts for capture group {group!r}.")
    return tuple(int(count) for count in counts)


def _paired_groups(candidate_counts, baseline_counts):
    if not isinstance(candidate_counts, Mapping) or not isinstance(baseline_counts, Mapping):
        raise ValueError("Capture group counts must be mappings.")
    if candidate_counts.keys() != baseline_counts.keys():
        raise ValueError("Candidate and baseline must have identical capture group IDs.")
    if any(not isinstance(group, str) or not group.strip() for group in candidate_counts):
        raise ValueError("Capture group IDs must be nonempty strings.")

    groups = []
    for group in sorted(candidate_counts):
        tn, fp, fn, tp = _confusion_counts(candidate_counts[group], group)
        base_tn, base_fp, base_fn, base_tp = _confusion_counts(baseline_counts[group], group)
        benign, attacks = tn + fp, fn + tp
        if (benign, attacks) != (base_tn + base_fp, base_fn + base_tp):
            raise ValueError(f"Candidate and baseline must have the same class support in {group!r}.")
        if benign or attacks:
            groups.append((benign, attacks, fp, tp, base_fp, base_tp))

    largest = max((benign + attacks for benign, attacks, *_ in groups), default=0)
    if largest * len(groups) > np.iinfo(np.int64).max:
        raise ValueError("Capture group counts exceed the supported bootstrap total.")
    return np.array(groups, dtype=np.int64).reshape(-1, 6)


def _metrics(totals):
    benign, attacks, fp, tp, base_fp, base_tp = np.moveaxis(totals, -1, 0)
    numerators = np.stack((tp, fp, base_tp, base_fp, tp - base_tp), axis=-1)
    denominators = np.stack((attacks, benign, attacks, benign, attacks), axis=-1)
    ratios = np.full(numerators.shape, np.nan)
    return np.divide(numerators, denominators, out=ratios, where=denominators != 0)


def _statistic(estimate, reason, draws, quantiles, minimum_valid_share):
    result = {
        "estimate": float(estimate) if np.isfinite(estimate) else None,
        "interval": None,
        "available": False,
        "reason": reason,
        "valid_draws": 0,
    }
    if reason is not None:
        return result
    valid = draws[np.isfinite(draws)]
    result["valid_draws"] = len(valid)
    if len(valid) / len(draws) < minimum_valid_share:
        result["reason"] = "too_few_valid_draws"
        return result
    lower, upper = np.quantile(valid, quantiles, method="linear")
    if lower == upper:
        result["reason"] = "degenerate_interval"
        return result
    return {**result, "available": True, "interval": [float(lower), float(upper)]}


def paired_group_uncertainty(candidate_counts, baseline_counts, settings) -> dict:
    """Report percentile intervals for pooled class rates and paired recall gain.

    Each mapping contains (TN, FP, FN, TP) from scoring the same eligible rows
    in each original recording. Class denominators must agree for every group.
    Groups with no eligible rows are reported in the total group count and
    provide no resampling units. One-class groups remain resampling units.
    """
    count, seed, minimum_groups, minimum_benign, minimum_attacks, quantiles, valid_share = _read_settings(settings)
    groups = _paired_groups(candidate_counts, baseline_counts)
    benign_bearing = int(np.count_nonzero(groups[:, 0]))
    attack_bearing = int(np.count_nonzero(groups[:, 1]))
    estimates = _metrics(groups.sum(axis=0))

    reasons = []
    for support, minimum in (
        (attack_bearing, minimum_attacks), (benign_bearing, minimum_benign),
        (attack_bearing, minimum_attacks), (benign_bearing, minimum_benign),
        (attack_bearing, minimum_attacks),
    ):
        if support == 0:
            reasons.append("no_class_support")
        elif len(groups) < minimum_groups:
            reasons.append("too_few_capture_groups")
        elif support < minimum:
            reasons.append("too_few_class_bearing_groups")
        else:
            reasons.append(None)

    draws = np.empty((0, len(estimates)))
    if None in reasons:
        draws = np.empty((count, len(estimates)))
        rng = np.random.Generator(np.random.PCG64(seed))
        batch_size = max(1, min(256, 65_536 // len(groups)))
        for start in range(0, count, batch_size):
            stop = min(start + batch_size, count)
            indices = rng.integers(len(groups), size=(stop - start, len(groups)))
            draws[start:stop] = _metrics(groups[indices].sum(axis=1))

    recall, false_alert, base_recall, base_false_alert, gain = (
        _statistic(estimate, reason, values, quantiles, valid_share)
        for estimate, reason, values in zip(estimates, reasons, draws.T, strict=True)
    )
    return {
        "method": "paired_capture_group_percentile_bootstrap",
        "groups": {
            "total": len(candidate_counts), "scored": len(groups),
            "benign_bearing": benign_bearing, "attack_bearing": attack_bearing,
        },
        "draws": count,
        "seed": seed,
        "quantiles": list(quantiles),
        "candidate": {"attack_recall": recall, "benign_false_alert_rate": false_alert},
        "baseline": {"attack_recall": base_recall, "benign_false_alert_rate": base_false_alert},
        "paired_attack_recall_gain": gain,
    }
