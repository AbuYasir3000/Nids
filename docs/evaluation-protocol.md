# NetraIDS Phase 18 evaluation protocol

The protocol was recorded on November 26, 2026 at 17:57 India Standard Time before the new candidates scored a holdout. Phase 17’s fixed-cutoff diagnostics on July 6 were already available. The protocol pins the corpus, candidate artifacts, dataset inventory, and sealed external families. [Frozen protocol](../benchmarks/evaluation-protocol-v1.json) · [Calibration receipt](../benchmarks/calibration-selection-v1.reference.json)

## Calibrate and nominate

Use the July 6 CIC-IDS2017 recording, with 456,311 benign and 2,216 attack flows. The **0.1% budget** permits at most 456 observed benign alerts. For each model, use the 457th-highest benign score as the threshold and alert only on a strictly higher score. Every score tied at the threshold stays below the alert decision. The always-benign baseline flags zero rows.

The threshold depends only on benign calibration scores. Rank learned candidates by more detected attacks, fewer false alerts, smaller artifact size, and then candidate ID. Nomination requires **at least 10% attack recall** under the budget. This cap measures the observed operating point for one recording. Performance on a different population needs independent measurement. [Cutoff implementation](../src/select_operating_points.py) · [Order-statistic classification under false-positive constraints](https://pmc.ncbi.nlm.nih.gov/articles/PMC5804623/)

## Calibration result

| Candidate | Detected attacks out of 2,216 | False alerts out of 456,311 | Attack recall |
| --- | ---: | ---: | ---: |
| Isolation Forest | 10 | 426 | 0.451% |
| Deep Learning | 3 | 456 | 0.135% |
| Boosted Trees | 2 | 453 | 0.090% |
| Random Forest | 0 | 434 | 0.000% |
| Linear Regression | 0 | 456 | 0.000% |
| Logistic Regression | 0 | 456 | 0.000% |
| Always benign | 0 | 0 | 0.000% |

Every learned candidate met the benign budget. Zero met the recall requirement, so the receipt has a null nominee. The ranking stays available for diagnostics. One calibration day supplies too few independent groups for capture-level intervals. The receipt retains descriptive flow-level intervals.

## Held-out evaluation and uncertainty

- **Development check.** Apply saved cutoffs unchanged to the July 7 development test. This recording informed earlier phases. The new candidates remain unscored on it until Phase 19.
- **Independent check.** TRUST Lab v0 is the primary reserved candidate. Qualify shared features, fingerprints, label coverage, and original recording boundaries before scoring. Class-specific exports and arbitrary row shards need capture provenance. Record an inconclusive outcome when the qualified data supplies insufficient support. [Dataset inventory](dataset-inventory.md#reserved-external-evaluation)
- **Confirmation.** For a locked nominee, require at least 10% observed recall and a benign false-alert rate of at most 0.1%. A supported claim requires the lower capture-level recall endpoint and upper false-alert endpoint to meet these bounds. Keep candidate selection and cutoff tuning on development data.
- **Source-diversity contrast.** Match the single-source and pooled arms by architecture, training row count, binary label counts, and scored population. Calibrate each arm on the same development recording at the same benign budget. Disclose attack-family and source composition. Require the lower paired recall-gain endpoint to reach **5 percentage points** with both arms meeting the false-alert cap.
- **Intervals.** Use descriptive flow-level 95% Wilson intervals. For capture-level evidence, draw 10,000 seeded paired resamples of whole groups within each testbed and use the 2.5th and 97.5th percentiles. Require at least 10 eligible groups and at least five groups bearing the relevant class. Keep one-class groups, mark zero denominators unavailable, and treat fewer than 95% valid draws or a degenerate interval as insufficient. [Bootstrap implementation](../src/capture_group_intervals.py) · [Cluster bootstrap methodology](https://doi.org/10.1111/j.1467-9868.2007.00593.x)
- **Common evidence.** Use the same eligible flows for all candidates. Record per-group confusion counts and pooled accuracy, balanced accuracy, precision, recall, F1, benign false-alert rate, average precision, and ROC AUC where defined. Report coverage failures, compute time, memory, and artifact size.

## Reproduce calibration

From the repository root, use the Phase 17 Python environment and the saved Phase 16 and 17 directories.

```bash
VECLIB_MAXIMUM_THREADS=1 LOKY_MAX_CPU_COUNT=1 "$HOME/.venvs/netraids/bin/python" \
  -m src.select_operating_points \
  --corpus-dir data/processed/netraids-corpus-v1 \
  --candidates-dir data/processed/netraids-candidates-v1 \
  --verify
```

The runner checks pinned artifact sizes and fingerprints before loading each bundle. It verifies ordered score fingerprints and recomputes the aggregate receipt. The input CSV allowlist contains only the calibration file. Supply `--output <new-path>` to write a fresh copy. [Verification code](../src/select_operating_points.py)
