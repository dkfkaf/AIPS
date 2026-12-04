"""Reload trusted B3 CPU models and measure their B4 inference costs."""

from contextlib import contextmanager
import hashlib
from io import BytesIO
from pathlib import Path
import sys
from time import perf_counter_ns

from tools.b2_prepare_splits import FEATURE_NAMES


ARTIFACT_NAMES = {
    "mlp": "mlp.pt",
    "logistic_regression": "logistic_regression.joblib",
    "random_forest": "random_forest.joblib",
    "xgboost": "xgboost.json",
}
WARMUP_CALLS = 32
SINGLE_CALLS = 256
BATCH_ROWS = 1024
BATCH_CALLS = 5


def _features(np, features):
    matrix = np.asarray(features)
    if matrix.ndim != 2 or not len(matrix) or matrix.shape[1] != len(FEATURE_NAMES):
        raise ValueError("expected a nonempty matrix of sixteen features per snapshot")
    if matrix.dtype.kind not in "iuf":
        raise ValueError("features must be real numbers")
    with np.errstate(over="ignore", invalid="ignore"):
        matrix = np.asarray(matrix, dtype=np.float32, order="C")
    if not np.isfinite(matrix).all():
        raise ValueError("features must be finite float32 values")
    return matrix


def _load_mlp(payload, config):
    import torch
    from torch import nn

    if (config.get("layers") != [len(FEATURE_NAMES), 32, 16, 1]
            or config.get("device") != "cpu" or config.get("dropout") != 0.1):
        raise ValueError("unexpected B3 MLP configuration")

    def linear(inputs, outputs):
        return nn.Linear(inputs, outputs, device="cpu", dtype=torch.float32)

    with torch.random.fork_rng(devices=[]):
        model = nn.Sequential(
            linear(len(FEATURE_NAMES), 32), nn.ReLU(), nn.Dropout(config["dropout"]),
            linear(32, 16), nn.ReLU(), nn.Dropout(config["dropout"]),
            linear(16, 1),
        )
    with BytesIO(payload) as checkpoint:
        model.load_state_dict(torch.load(checkpoint, map_location="cpu", weights_only=True))
    model.eval()

    def predict(matrix):
        with torch.inference_mode():
            features = torch.tensor(matrix, dtype=torch.float32, device="cpu")
            return torch.sigmoid(model(features).squeeze(-1)).numpy()

    return predict


def _load_classifier(name, payload):
    if name == "xgboost":
        from xgboost import XGBClassifier

        model = XGBClassifier(n_jobs=1, device="cpu")
        model.load_model(bytearray(payload))
    else:
        import joblib
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.linear_model import LogisticRegression

        expected = LogisticRegression if name == "logistic_regression" else RandomForestClassifier
        with BytesIO(payload) as artifact:
            model = joblib.load(artifact)
        if type(model) is not expected:
            raise ValueError(f"unexpected classifier for {name}")
        if name == "random_forest" and model.n_jobs != 1:
            raise ValueError("B3 random forest must use one inference thread")
    if model.n_features_in_ != len(FEATURE_NAMES) or tuple(model.classes_) != (0, 1):
        raise ValueError(f"unexpected feature count or classes for {name}")

    return lambda matrix: model.predict_proba(matrix)[:, 1]


def load_candidate(candidate_name, artifact_path, candidate_report):
    """Return a scorer for a verified, locally generated B3 artifact.

    The caller must establish the B3 report's trust before using it here.
    In particular, the two joblib artifacts use pickle deserialization.
    Enter inference_threads after loading before scoring the evaluation matrix.
    """
    import numpy as np

    path = Path(artifact_path)
    name = ARTIFACT_NAMES.get(candidate_name)
    if (name is None or path.name != name or candidate_report.get("model_file") != name
            or path.is_symlink()):
        raise ValueError(f"unexpected B3 artifact for {candidate_name}")
    payload = path.read_bytes()
    if hashlib.sha256(payload).hexdigest() != candidate_report.get("model_sha256"):
        raise ValueError(f"{name} SHA-256 differs from the B3 report")
    if candidate_name == "mlp":
        predictor = _load_mlp(payload, candidate_report["config"])
    else:
        predictor = _load_classifier(candidate_name, payload)

    def predict(features):
        matrix = _features(np, features)
        scores = np.asarray(predictor(matrix))
        if (scores.shape != (len(matrix),) or not np.isfinite(scores).all()
                or not ((0 <= scores) & (scores <= 1)).all()):
            raise ValueError(f"invalid probability scores for {candidate_name}")
        return scores

    return predict


@contextmanager
def inference_threads():
    """Use one CPU thread for libraries loaded by the candidate scorer."""
    from threadpoolctl import threadpool_limits

    torch = sys.modules.get("torch")
    previous = torch.get_num_threads() if torch is not None else 1
    if previous != 1:
        torch.set_num_threads(1)
    try:
        with threadpool_limits(limits=1):
            yield
    finally:
        if previous != 1:
            torch.set_num_threads(previous)


def measure_inference(predict, features):
    """Time warmed calls, including matrix and score checks but excluding model load."""
    import numpy as np

    matrix = _features(np, features)
    indices = np.linspace(0, len(matrix) - 1, min(len(matrix), SINGLE_CALLS), dtype=int)
    batch = matrix[:BATCH_ROWS]

    def elapsed(data):
        start = perf_counter_ns()
        predict(data)
        return (perf_counter_ns() - start) / 1000

    with inference_threads():
        for count in range(WARMUP_CALLS):
            index = indices[count % len(indices)]
            predict(matrix[index:index + 1])
        predict(batch)
        single_times = [elapsed(matrix[index:index + 1]) for index in indices]
        batch_times = [elapsed(batch) for _ in range(BATCH_CALLS)]
    return {
        "cpu_threads": 1,
        "single_snapshot_calls": len(single_times),
        "single_snapshot_p50_us": float(np.percentile(single_times, 50)),
        "single_snapshot_p95_us": float(np.percentile(single_times, 95)),
        "batch_rows": len(batch),
        "batch_calls": len(batch_times),
        "batch_median_us": float(np.median(batch_times)),
    }
