# B3 Candidate Model Implementation Plan

**Goal** Train and save the four approved binary classifiers on the same B2 training set.

**Architecture** The runner verifies B2 train and validation files and the scaler, passes the same standardized 16 inputs to each classifier, saves reloadable candidates and validation scores, and records hashes and settings. The test set is reserved for B4.

**Tech stack** Python 3, NumPy, PyTorch CPU, scikit-learn, XGBoost, unittest.

**Spec** [Project specification](../../../PROJECT_SPEC.md), [B2 split contract](../../b2-data-splits.md).

- [x] Verify the Wednesday and Thursday paths, hashes, schema, feature order and binary targets against the B2 report. Reject invalid artifacts before training and preserve the identity of each validation snapshot.
- [x] Implement fixed configurations for MLP, logistic regression, random forest and XGBoost (max depth 3). Pin one seed and one CPU thread per learner. Use validation Flow-level average precision for MLP checkpointing within its preset epoch limit.
- [x] Train every candidate, compare predictions before and after reloading the local artifact, and publish only a complete run. Preserve B2 scaler, schema, configs, validation scores and learning records.
- [x] Run unit tests and rerun the four candidates to compare scores. Record the artifacts and sample limits in project docs. The common false-alarm budget, model choice and test evaluation are B4 work.
