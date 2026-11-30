# NetraIDS Phase 17 model candidates

Seven research candidates scored the same July 6 CIC-IDS2017 calibration recording of 458,527 flows, with 2,216 labeled attacks. The receipt records each model’s fit cohort, seed, feature order, preprocessing, artifact fingerprint, and ordered score fingerprint. [Phase 16 corpus](training-corpus.md) · [Candidate receipt](../benchmarks/model-candidates-v1.reference.json)

## Fit and scoring rules

| Candidate | Fit settings | Attack decision at fixed cutoff |
| --- | --- | --- |
| Random Forest | 48 trees, depth 14, minimum leaf 64, and 25% bootstrap samples. Training-median imputation. | Class-1 score ≥ 0.5 |
| Isolation Forest | 64 trees and up to 2,048 benign samples per tree. Imputation and fitting use the 738,000 benign rows. | Negated centered score > 0 |
| Linear Regression | Ordinary least squares after training-median imputation, `log1p`, and standard scaling. | Raw least-squares score ≥ 0.5 |
| Logistic Regression | L-BFGS with `C=1` and the same preprocessing. | Class-1 score ≥ 0.5 |
| Deep Learning | A ReLU network with 32 and 16 hidden units, Adam, and a fixed 16-epoch budget. Training-only imputation and scaling. | Class-1 score ≥ 0.5 |
| Boosted Trees | Histogram gradient boosting, 80 iterations, up to 15 leaves per tree, and native missing-value routing. | Class-1 score ≥ 0.5 |
| Always benign | Constant benign prediction. | Constant zero score with a strict > 0 rule |

The supervised estimators receive all 900,000 training rows. Capture identifiers, timestamps, and original class names stay outside the seven-feature matrix. Randomized estimators use seed 409. [Complete model definitions](../src/candidate_models.py)

## Calibration diagnostics

| Candidate | Accuracy | Attack recall | Benign false-alert rate |
| --- | ---: | ---: | ---: |
| Random Forest | 93.202% | 7.852% | 6.383% |
| Isolation Forest | 88.828% | 4.783% | 10.764% |
| Linear Regression | 98.143% | 0.000% | 1.381% |
| Logistic Regression | 98.159% | 0.000% | 1.364% |
| Deep Learning | 95.286% | 4.242% | 4.271% |
| Boosted Trees | 99.423% | 0.090% | 0.094% |
| Always benign | 99.517% | 0.000% | 0.000% |

The calibration recording is 99.517% benign. The baseline’s accuracy illustrates the need to read recall and false alerts alongside accuracy. The neural model reached its 16-epoch limit and reported a convergence warning. The receipt includes confusion matrices, precision, F1, average precision, ROC AUC, and flow-level intervals. Threshold selection and independent performance claims follow Phases 18 and 19. Those phases have their own development and external evaluation populations. [Evaluation roadmap](roadmap.md#phase-18--freeze-the-evaluation-and-selection-protocol)

## Run and verify

Run from the repository root with the pinned Python 3.13 environment. Choose a fresh output directory for each fit.

```bash
VECLIB_MAXIMUM_THREADS=1 LOKY_MAX_CPU_COUNT=1 python -m src.train_candidates \
  --corpus-dir data/processed/netraids-corpus-v1 \
  --output-dir data/processed/netraids-candidates-v1
```

The runner verifies the Phase 16 manifest and opens only `train.csv` and `calibration.csv`. It checks file fingerprints, row counts, recording groups, and labels before fitting. The output contains seven local research bundles and `manifest.json`. The checked-in receipt holds aggregate evidence and the implementation fingerprints. It records fit and scoring time, artifact size, cumulative process peak memory, and observed thread-pool settings. [Training runner](../src/train_candidates.py) · [Boundary tests](../tests/test_train_candidates.py)

The runner reloads each newly written bundle and checks that it reproduces scores on the first 2,048 calibration rows. Two full fits under the recorded runtime also produced byte-identical artifacts and matching ordered score hashes for all seven candidates. Timing and memory in the receipt describe one specific run.
