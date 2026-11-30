# NetraIDS Phase 19 evaluation

Phase 19 scored the seven Phase 17 artifacts and the registered training contrasts on the same **702,891 eligible CIC-IDS2017 flows**. All cutoffs were fixed before this scoring run. July 7 contributed three files from one previously studied recording day, so the results are development diagnostics. Phase 18 produced zero nominees and promotion remains pending. [Frozen protocol](evaluation-protocol.md) · [Experiment registration](../benchmarks/phase19-experiments-v1.json) · [Evaluation receipt](../benchmarks/phase19-evaluation-v1.reference.json)

## Locked development results

The input files comprised 703,245 rows. Phase 15 excluded 354 rows before this evaluation. The common denominator has 413,974 benign flows and 288,917 attacks. The 0.1% cap permits at most 413 benign false alerts.

| Candidate | Attacks detected | Attack recall | Benign false alerts | False-alert rate |
| --- | ---: | ---: | ---: | ---: |
| Boosted Trees | 81,538 | 28.222% | 358 | 0.086% |
| Deep Learning | 80,573 | 27.888% | 229 | 0.055% |
| Random Forest | 81,172 | 28.095% | 421 | 0.102% |
| Logistic Regression | 21,451 | 7.425% | 579 | 0.140% |
| Linear Regression | 14,012 | 4.850% | 376 | 0.091% |
| Isolation Forest | 0 | 0.000% | 372 | 0.090% |
| Always benign | 0 | 0.000% | 0 | 0.000% |

Boosted Trees detected 81,375 of 128,027 DDoS flows, 163 of 158,924 PortScan flows, and zero of 1,966 Bot flows. Its higher development recall therefore reflects mostly DDoS. Isolation Forest led the July 6 calibration ranking and detected zero attacks on July 7. The receipt contains per-file and per-class confusion counts, accuracy, balanced accuracy, precision, F1, ROC AUC, average precision, descriptive flow-level intervals, and measured resources. All three files share one recording group, so capture-level intervals are unavailable. [Complete metrics](../benchmarks/phase19-evaluation-v1.reference.json)

## Matched-size and scaling contrasts

All arms use the fixed Phase 17 supervised Random Forest settings. Build the single-source arm from the three original CIC-IDS2017 training days with the same training deduplication and seeded ranking. Select a nested half-size pooled arm under the same source-by-binary-target proportions. Fit each new arm on its training rows and lock its own cutoff using only July 6 benign scores. The full pooled arm uses the original Phase 17 artifact and Phase 18 cutoff. [Pre-scoring lock](../benchmarks/phase19-locked-arms-v1.reference.json)

| Random Forest arm | Training flows | Attack recall | Benign false alerts | False-alert rate |
| --- | ---: | ---: | ---: | ---: |
| CIC-IDS2017 only | 900,000 | 27.179% | 436 | 0.105% |
| Pooled half-size | 450,000 | 27.703% | 381 | 0.092% |
| Pooled full-size | 900,000 | 28.095% | 421 | 0.102% |

At 900,000 rows, the pooled arm gained **0.916 percentage points** of recall, below the registered 5-point minimum. Both 900,000-row arms exceeded the benign cap. Doubling the pooled mixture gained **0.392 points** of recall and increased false alerts beyond the cap. The 900,000-row arms match 738,000 benign and 162,000 attack labels. The pooled arm introduces CIC-IDS2018 Infiltration, so the comparison also changes attack-family composition. These results describe the observed development day.

## Independent admission and RC1

The TRUST Lab v0 assessment is **inconclusive before scoring**. The publisher describes 16 single-class files, including one benign class file. The exact source fingerprints and the required feature and recording-level provenance could not be verified. A verified map to at least five independent benign-bearing recordings is required for a capture-level false-alert claim under the frozen protocol. Zero TRUST Lab rows were scored. [Qualification receipt](../benchmarks/phase19-external-qualification-v1.json) · [Institutional dataset record](https://portalinvestigacion.upct.es/documentos/69821f20df011a1efbe63b28?lang=en_US) · [Publisher study](https://doi.org/10.3389/fcomp.2026.1803271)

The November 29 follow-up checked the publisher record, study, and authors' public archive documentation. The study identifies CICFlowMeter v4 and directional byte totals. The available metadata leaves the model contract's exact duration units and payload-only byte semantics unresolved. The authors describe the benign archive parts as byte splits of a gzip file. Establishing recording-group support requires a verified map back to the original captures. [Publisher study](https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1803271/full) · [Authors' dataset repository](https://github.com/trustlabupct/trustlab_dataset)

RC1 remains historical context. Its published ASEADOS-SDN-IoT results use a different input contract and population. RC1 also includes training exposure to CIC-IDS2017, which precludes a fair head-to-head holdout comparison on this development day. The Phase 19 receipt preserves the RC1 confusion counts and source fingerprint. [Historical RC1 results](../release/README.md#independent-results)

## Reproduce

Run from the repository root in the pinned Python 3.13 environment. Create a fresh directory for fitted arm files. The preparation step reads training and calibration inputs. The evaluation step verifies the pre-scoring lock before opening the development test. The reference comparison ignores only scoring time, which varies across runs.

```bash
netra_phase19="$(mktemp -d /tmp/netra-phase19.XXXXXX)"
VECLIB_MAXIMUM_THREADS=1 LOKY_MAX_CPU_COUNT=1 "$HOME/.venvs/netraids/bin/python" \
  -m src.prepare_scaling_arms --corpus-dir data/processed/netraids-corpus-v1 \
  --raw-dir data/raw --output-dir "$netra_phase19/arms" &&
VECLIB_MAXIMUM_THREADS=1 LOKY_MAX_CPU_COUNT=1 "$HOME/.venvs/netraids/bin/python" \
  -m src.run_phase19_evaluation --corpus-dir data/processed/netraids-corpus-v1 \
  --candidates-dir data/processed/netraids-candidates-v1 --arms-dir "$netra_phase19/arms" --verify
```

## Confirm a qualified nominee on independent data

The independent runner checks the frozen nomination before opening the admission receipt or matrix. Phase 18 v1 finished with zero nominees, so this command exits at that first check for the current release. A confirmatory run requires a new versioned calibration selection that nominates a model and a verified independent population. [Calibration outcome](evaluation-protocol.md#calibration-result)

The research reviewer supplies the SHA-256 of an admission JSON that binds the reserved testbed to the selection, protocol, and feature contract. The receipt records the exact publisher source fingerprints, the normalized CSV's fingerprint and row count, the completed admission checks, and benign and attack counts per original recording. The normalized CSV uses the shared seven features plus `dataset_id`, `capture_id`, `capture_group`, `label`, `target`, and `source_row`. Each row retains its original capture identity, and every admitted row is scored at the frozen cutoff. [Admission checks and scorer](../src/independent_confirmation.py) · [Shared feature contract](shared-flow-contract.md)

```bash
"$HOME/.venvs/netraids/bin/python" -m src.independent_confirmation \
  --bundle-dir "$netra_bundle_dir" --admission "$netra_admission_json" \
  --admission-sha256 "$netra_reviewed_admission_sha" --matrix "$netra_independent_matrix" \
  --output "$netra_confirmation_receipt"
```

The output records pooled and per-recording metrics, ordered score fingerprints, and the capture-group qualification result for review. The serving registry only accepts evidence pinned by a reviewed release. The synthetic tests cover an eligible result, a missed recall floor, fingerprint mismatches, and inadequate recording support. [Promotion evaluation](../src/serving_qualification.py) · [Confirmation tests](../tests/test_independent_confirmation.py)
