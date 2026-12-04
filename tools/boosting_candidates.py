"""Train and reload the four supplemental CPU boosting candidates."""

from functools import partial
from pathlib import Path
from time import perf_counter

from tools.b3_models import _checked_result


TREE_LIMIT = 128
DEPTH_LIMIT = 3
GRADIENT_LEARNING_RATE = 0.05
MODEL_FILES = {
    "lightgbm": "lightgbm.txt",
    "catboost": "catboost.cbm",
    "hist_gradient_boosting": "hist_gradient_boosting.joblib",
    "adaboost": "adaboost.joblib",
}


def _positive_probabilities(model, features, **options):
    return model.predict_proba(features, **options)[:, 1]


def _result(validation_x, original, restored, path, config, elapsed, package, version, trees):
    import numpy as np

    before = original(validation_x)
    after = restored(validation_x)
    if after.shape != (len(validation_x),):
        raise RuntimeError(f"Unexpected validation score shape for {path.name}")
    verified = _checked_result(np, before, after, path, config, {"trees": int(trees)})
    return {
        **verified,
        "predict": restored,
        "fit_seconds": elapsed,
        "package": package,
        "package_version": version,
    }


def _fit_lightgbm(lightgbm, train_x, train_y, validation_x, path, seed):
    config = {
        "objective": "binary", "metric": "binary_logloss", "device_type": "cpu",
        "max_depth": DEPTH_LIMIT, "num_leaves": 2 ** DEPTH_LIMIT,
        "learning_rate": GRADIENT_LEARNING_RATE, "num_threads": 1,
        "seed": seed, "deterministic": True, "force_col_wise": True, "verbosity": -1,
    }
    started = perf_counter()
    model = lightgbm.train(
        config, lightgbm.Dataset(train_x, label=train_y), num_boost_round=TREE_LIMIT,
    )
    elapsed = perf_counter() - started
    model.save_model(str(path))
    restored = lightgbm.Booster(model_file=str(path))
    return _result(
        validation_x, partial(model.predict, num_threads=1),
        partial(restored.predict, num_threads=1), path,
        {**config, "num_boost_round": TREE_LIMIT}, elapsed,
        "lightgbm", lightgbm.__version__, restored.current_iteration(),
    )


def _fit_catboost(catboost, train_x, train_y, validation_x, path, seed):
    config = {
        "iterations": TREE_LIMIT, "depth": DEPTH_LIMIT, "learning_rate": GRADIENT_LEARNING_RATE,
        "loss_function": "Logloss", "grow_policy": "SymmetricTree", "random_seed": seed,
        "task_type": "CPU", "thread_count": 1, "allow_writing_files": False, "verbose": False,
    }
    model = catboost.CatBoostClassifier(**config)
    started = perf_counter()
    model.fit(train_x, train_y)
    elapsed = perf_counter() - started
    model.save_model(str(path), format="cbm")
    restored = catboost.CatBoostClassifier()
    restored.load_model(str(path), format="cbm")
    return _result(
        validation_x, partial(_positive_probabilities, model, thread_count=1),
        partial(_positive_probabilities, restored, thread_count=1), path, config,
        elapsed, "catboost", catboost.__version__, restored.tree_count_,
    )


def _fit_sklearn(model, train_x, train_y, validation_x, path, config):
    import joblib
    import sklearn

    started = perf_counter()
    model.fit(train_x, train_y)
    elapsed = perf_counter() - started
    with path.open("xb") as artifact:
        joblib.dump(model, artifact, compress=3)
    # Load only the pickle-based artifact created by this fit.
    restored = joblib.load(path)
    trees = restored.n_iter_ if hasattr(restored, "n_iter_") else len(restored.estimators_)
    return _result(
        validation_x, partial(_positive_probabilities, model),
        partial(_positive_probabilities, restored), path, config,
        elapsed, "scikit-learn", sklearn.__version__, trees,
    )


def train_boosting_candidates(train_x, train_y, validation_x, output_dir, seed):
    """Fit on the supplied training arrays and score the unchanged validation matrix."""
    import catboost
    import lightgbm
    from sklearn.ensemble import AdaBoostClassifier, HistGradientBoostingClassifier
    from sklearn.tree import DecisionTreeClassifier
    from threadpoolctl import threadpool_limits

    directory = Path(output_dir)
    paths = {name: directory / filename for name, filename in MODEL_FILES.items()}
    for path in paths.values():
        if path.exists() or path.is_symlink():
            raise FileExistsError(path)

    hist_config = {
        "loss": "log_loss", "max_iter": TREE_LIMIT, "max_depth": DEPTH_LIMIT,
        "max_leaf_nodes": 2 ** DEPTH_LIMIT, "learning_rate": GRADIENT_LEARNING_RATE,
        "early_stopping": False, "random_state": seed,
    }
    # AdaBoost's estimator weights use the algorithm's own default learning rate.
    ada_config = {"n_estimators": TREE_LIMIT, "learning_rate": 1.0, "random_state": seed}
    ada_tree = DecisionTreeClassifier(max_depth=DEPTH_LIMIT)

    with threadpool_limits(limits=1):
        return {
            "lightgbm": _fit_lightgbm(lightgbm, train_x, train_y, validation_x, paths["lightgbm"], seed),
            "catboost": _fit_catboost(catboost, train_x, train_y, validation_x, paths["catboost"], seed),
            "hist_gradient_boosting": _fit_sklearn(
                HistGradientBoostingClassifier(**hist_config), train_x, train_y, validation_x,
                paths["hist_gradient_boosting"], hist_config,
            ),
            "adaboost": _fit_sklearn(
                AdaBoostClassifier(estimator=ada_tree, **ada_config), train_x, train_y, validation_x,
                paths["adaboost"], {**ada_config, "estimator": {"max_depth": DEPTH_LIMIT}},
            ),
        }
