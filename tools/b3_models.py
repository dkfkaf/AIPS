"""Fit the four B3 candidates and verify their local model artifacts."""

from pathlib import Path


def _flow_max_scores(np, scores, flow_ids, flow_count):
    grouped = np.zeros(flow_count, dtype=scores.dtype)
    np.maximum.at(grouped, flow_ids, scores)
    return grouped


def _checked_result(np, before, after, path, config, training):
    if not np.array_equal(before, after):
        raise RuntimeError(f"Reloaded predictions differ for {path.name}")
    if not (np.isfinite(after).all() and ((0 <= after) & (after <= 1)).all()):
        raise RuntimeError(f"Invalid validation scores for {path.name}")
    return {
        "scores": after,
        "model_file": path.name,
        "config": config,
        "training": {**training, "reload_verified": True},
    }


def _train_mlp(np, torch, train_x, train_y, val_x, val_y, flow_ids, path, seed):
    from sklearn.metrics import average_precision_score
    from torch import nn
    from torch.utils.data import DataLoader, TensorDataset

    config = {
        "layers": [16, 32, 16, 1],
        "dropout": 0.1,
        "batch_size": 128,
        "optimizer": "Adam",
        "learning_rate": 0.001,
        "loss": "BCEWithLogitsLoss",
        "max_epochs": 80,
        "patience": 10,
        "checkpoint_metric": "validation_flow_ap",
        "checkpoint_score": "max_snapshot_score",
        "seed": seed,
        "device": "cpu",
    }

    def new_model():
        return nn.Sequential(
            nn.Linear(16, 32, device="cpu"), nn.ReLU(), nn.Dropout(config["dropout"]),
            nn.Linear(32, 16, device="cpu"), nn.ReLU(), nn.Dropout(config["dropout"]),
            nn.Linear(16, 1, device="cpu"),
        )

    def predict(model):
        model.eval()
        with torch.inference_mode():
            return torch.sigmoid(model(validation).squeeze(-1)).numpy()

    train_features = torch.tensor(train_x, dtype=torch.float32, device="cpu")
    train_labels = torch.tensor(train_y, dtype=torch.float32, device="cpu")
    validation = torch.tensor(val_x, dtype=torch.float32, device="cpu")
    flow_count = int(flow_ids.max()) + 1
    flow_labels = np.zeros(flow_count, dtype=val_y.dtype)
    flow_labels[flow_ids] = val_y

    with torch.random.fork_rng(devices=[]):
        torch.random.default_generator.manual_seed(seed)
        generator = torch.Generator(device="cpu").manual_seed(seed)
        batches = DataLoader(
            TensorDataset(train_features, train_labels),
            batch_size=config["batch_size"], shuffle=True, generator=generator,
        )
        model = new_model()
        optimizer = torch.optim.Adam(model.parameters(), lr=config["learning_rate"])
        loss_function = nn.BCEWithLogitsLoss()
        learning_curve = []
        best_state, best_score, best_epoch = None, -1.0, 0

        for epoch in range(1, config["max_epochs"] + 1):
            model.train()
            loss_sum = 0.0
            for features, targets in batches:
                optimizer.zero_grad(set_to_none=True)
                loss = loss_function(model(features).squeeze(-1), targets)
                loss.backward()
                optimizer.step()
                loss_sum += float(loss.detach()) * len(targets)
            scores = predict(model)
            grouped_scores = _flow_max_scores(np, scores, flow_ids, flow_count)
            metric = float(average_precision_score(flow_labels, grouped_scores))
            learning_curve.append({
                "epoch": epoch,
                "training_loss": loss_sum / len(train_y),
                "validation_flow_ap": metric,
            })
            if metric > best_score:
                best_score, best_epoch = metric, epoch
                best_state = {key: value.clone() for key, value in model.state_dict().items()}
            if epoch - best_epoch >= config["patience"]:
                break

        model.load_state_dict(best_state)
        before = predict(model)
        with path.open("xb") as checkpoint:
            torch.save(best_state, checkpoint)
        restored = new_model()
        restored.load_state_dict(torch.load(path, map_location="cpu", weights_only=True))
        return _checked_result(np, before, predict(restored), path, config, {
            "epochs_run": len(learning_curve),
            "best_epoch": best_epoch,
            "best_validation_flow_ap": best_score,
            "learning_curve": learning_curve,
        })


def _train_sklearn(np, model, train_x, train_y, val_x, path, config):
    import joblib

    model.fit(train_x, train_y)
    before = model.predict_proba(val_x)[:, 1]
    with path.open("xb") as artifact:
        joblib.dump(model, artifact, compress=3)
    # The pickle-based loader only reads the model this run just created.
    restored = joblib.load(path)
    return _checked_result(np, before, restored.predict_proba(val_x)[:, 1], path, config, {})


def _train_xgboost(np, train_x, train_y, val_x, path, seed):
    from xgboost import XGBClassifier

    config = {
        "n_estimators": 128, "max_depth": 3, "learning_rate": 0.05, "min_child_weight": 3,
        "reg_lambda": 1.0, "tree_method": "hist", "objective": "binary:logistic",
        "eval_metric": "logloss", "device": "cpu", "n_jobs": 1, "random_state": seed,
    }
    model = XGBClassifier(**config)
    model.fit(train_x, train_y)
    before = model.predict_proba(val_x)[:, 1]
    model.save_model(path)
    restored = XGBClassifier(n_jobs=1, device="cpu")
    restored.load_model(path)
    return _checked_result(np, before, restored.predict_proba(val_x)[:, 1], path, config, {})


def train_candidates(train_x, train_y, val_x, val_y, val_flow_ids, output_dir, seed):
    """Train on identical B2 inputs and return scores in validation snapshot order."""
    import numpy as np
    import torch
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from threadpoolctl import threadpool_limits

    output_dir = Path(output_dir)
    paths = {
        "mlp": output_dir / "mlp.pt",
        "logistic_regression": output_dir / "logistic_regression.joblib",
        "random_forest": output_dir / "random_forest.joblib",
        "xgboost": output_dir / "xgboost.json",
    }
    for path in paths.values():
        if path.exists():
            raise FileExistsError(path)
    logistic_config = {"solver": "lbfgs", "C": 1.0, "max_iter": 1000, "random_state": seed}
    forest_config = {
        "n_estimators": 128, "max_depth": 8, "min_samples_leaf": 4,
        "max_features": "sqrt", "n_jobs": 1, "random_state": seed,
    }
    previous_threads = torch.get_num_threads()
    torch.set_num_threads(1)
    try:
        with threadpool_limits(limits=1):
            return {
                "mlp": _train_mlp(
                    np, torch, train_x, train_y, val_x, val_y, val_flow_ids, paths["mlp"], seed,
                ),
                "logistic_regression": _train_sklearn(
                    np, LogisticRegression(**logistic_config), train_x, train_y, val_x,
                    paths["logistic_regression"], {**logistic_config, "regularization": "l2"},
                ),
                "random_forest": _train_sklearn(
                    np, RandomForestClassifier(**forest_config), train_x, train_y, val_x,
                    paths["random_forest"], forest_config,
                ),
                "xgboost": _train_xgboost(np, train_x, train_y, val_x, paths["xgboost"], seed),
            }
    finally:
        torch.set_num_threads(previous_threads)
