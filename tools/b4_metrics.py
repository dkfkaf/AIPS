"""Metrics for one maximum score and one binary target per Flow."""

from itertools import groupby
from math import inf, nextafter
from numbers import Integral, Real
from operator import itemgetter


NO_ALERT_THRESHOLD = nextafter(1.0, inf)


def _in_score_range(value, upper_bound):
    return isinstance(value, Real) and not isinstance(value, bool) and 0 <= value <= upper_bound


def _checked_rows(targets, scores):
    rows = []
    positives = 0
    for target, score in zip(targets, scores, strict=True):
        if not isinstance(target, Integral) or isinstance(target, bool) or target not in (0, 1):
            raise ValueError("Flow targets must be binary integers")
        if not _in_score_range(score, 1):
            raise ValueError("Flow scores must be finite numbers from 0 to 1")
        rows.append((float(score), int(target)))
        positives += int(target)
    if not rows:
        raise ValueError("at least one scored Flow is required")
    return rows, positives, len(rows) - positives


def _score_groups(rows):
    for score, tied_rows in groupby(sorted(rows, reverse=True), key=itemgetter(0)):
        labels = [label for _, label in tied_rows]
        positives = sum(labels)
        yield score, positives, len(labels) - positives


def _point(threshold, tp, fp, positives, negatives):
    return {
        "threshold": threshold,
        "tp": tp,
        "fp": fp,
        "fn": positives - tp,
        "tn": negatives - fp,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / positives if positives else None,
        "fpr": fp / negatives if negatives else None,
    }


def operating_point(targets, scores, max_false_positives):
    """Maximize attack detections within the budget, then minimize false alerts."""
    rows, positives, negatives = _checked_rows(targets, scores)
    if (not isinstance(max_false_positives, Integral) or isinstance(max_false_positives, bool)
            or not 0 <= max_false_positives <= negatives):
        raise ValueError("false positive budget must be a whole number of normal Flows")

    threshold, best_tp, best_fp = NO_ALERT_THRESHOLD, 0, 0
    tp = fp = 0
    for score, group_tp, group_fp in _score_groups(rows):
        tp += group_tp
        fp += group_fp
        if fp > max_false_positives:
            break
        # Descending thresholds ensure this is the first and most conservative point
        # with this many true positives.
        if tp > best_tp:
            threshold, best_tp, best_fp = score, tp, fp
    return _point(threshold, best_tp, best_fp, positives, negatives)


def evaluate(targets, scores, threshold):
    """Evaluate a fixed inclusive threshold and rank scores at the Flow level."""
    if not _in_score_range(threshold, NO_ALERT_THRESHOLD):
        raise ValueError("threshold must be a probability or the no-alert sentinel")
    rows, positives, negatives = _checked_rows(targets, scores)

    threshold_tp = threshold_fp = tp = fp = 0
    weighted_precision = 0.0
    trapezoid_precision = 0.0
    previous_precision = 1.0
    twice_concordant_pairs = 0
    for score, group_tp, group_fp in _score_groups(rows):
        tp += group_tp
        fp += group_fp
        if score >= threshold:
            threshold_tp, threshold_fp = tp, fp
        precision = tp / (tp + fp)
        weighted_precision += group_tp * precision
        trapezoid_precision += group_tp * (previous_precision + precision) / 2
        previous_precision = precision
        # Each higher-scoring positive earns full credit and each tied positive half.
        twice_concordant_pairs += group_fp * (2 * tp - group_tp)

    point = _point(float(threshold), threshold_tp, threshold_fp, positives, negatives)
    point["average_precision"] = weighted_precision / positives if positives and negatives else None
    point["pr_auc"] = trapezoid_precision / positives if positives and negatives else None
    point["roc_auc"] = (twice_concordant_pairs / (2 * positives * negatives)
                        if positives and negatives else None)
    return point
