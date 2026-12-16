"""Small, dependency-free metric helpers for synthetic evaluation."""


def _ratio(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def classification_metrics(true_positive, false_positive, false_negative):
    precision = _ratio(true_positive, true_positive + false_positive)
    recall = _ratio(true_positive, true_positive + false_negative)
    f1 = _ratio(2 * precision * recall, precision + recall)
    return {
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def set_classification_metrics(expected, observed):
    expected = set(expected)
    observed = set(observed)
    return classification_metrics(
        len(expected & observed),
        len(observed - expected),
        len(expected - observed),
    )
