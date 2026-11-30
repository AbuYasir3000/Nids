# NetraIDS research record

The manuscript uses a venue-neutral LaTeX format so its claims and evaluation can mature with the project. [Working manuscript](manuscript.tex) · [BibTeX references](references.bib) · [Generated results table](rc1_results.tex) · [Phase history and roadmap](../docs/roadmap.md)

## Evidence ledger

| Status | Claim or planned test | Record |
| --- | --- | --- |
| Verified | The frozen RC1 classifiers flagged zero of 196,247 attacks on the external ASEADOS-SDN-IoT CSV. Isolation Forest recall was 17.450% at a 14.346% benign false-alert rate. | [Frozen model scores and confusion counts](../release/independent-evaluation.json) |
| Verified | The native managed upload processed the fixed 4,096-row slice and repeated the same replay evidence. | [Deployment receipt](../release/deployment-receipt.json) |
| Verified scope | The current corpus supports flow-level results from one external testbed. The publisher merged captures without a capture identifier in the flow CSV. | [Dataset definition](../benchmarks/independent-release-v1.json) · [Release limitations](../release/README.md#independent-results) |
| Verified by fixtures | Phase 13 runtime contract v2 excludes Ethernet padding from PCAP payload features and excludes exact placeholder labels from measured accuracy and recall. Novel named classes remain eligible for binary evaluation. | [PCAP regression fixtures](../tests/test_extractor_contract.py) · [Label tests](../tests/test_flow_contract.py) · [Versioned provenance](../src/model_provenance.py) |
| Verified regression | The Phase 13 runtime and RC1 model artifacts reproduced all six model confusion matrices on the pinned 457,044-flow ASEADOS-SDN-IoT CSV. Each of the 196,247 labeled attacks remained in the evaluated population. | [Pinned inputs](../benchmarks/independent-release-v1.json) · [RC1 reference counts](../release/independent-evaluation.json) · [Evaluator](../src/validate_release.py) |
| Verified baseline | The SHA-256-matched RC1 Random Forest v3 was fitted on 163,315 rows. The proposed five-to-sixfold budget is 816,575–979,890 eligible training rows. The published legacy and Phase 5 counts describe different experiments. | [Baseline measurement and inventory](../docs/dataset-inventory.md#training-size-baseline) · [Frozen model fingerprint](../release/manifest.json) |
| Screened sources | The Phase 14 inventory records eleven source variants, an exact ten-object AWS listing for CSE-CIC-IDS2018, reuse terms, and a reservation for independent evaluation candidates. Actual eligible populations are pending adapter and split qualification. | [Source plan](../docs/dataset-inventory.md) · [Machine-readable inventory](../benchmarks/dataset-inventory-v1.json) |
| Verified structural qualification | Phase 15 scans found 2,828,932 eligible CIC-IDS2017 rows across eight files and 323,951 eligible rows in the March 1 CSE-CIC-IDS2018 file. These counts precede deduplication and partition assignment. The shared feature and label normalization has cross-source fixture coverage. | [Contract and coverage](../docs/shared-flow-contract.md) · [Aggregate source receipts](../benchmarks/shared-flow-contract-v1.reference.json) · [Parity fixtures](../tests/test_training_flow_contract.py) |
| Measured development corpus | Phase 16 produced 900,000 training rows from two source collections, 458,527 calibration rows, and 702,891 development-test rows. The training budget is 5.51× the frozen deployed baseline. The calibration and development-test groups are CIC-IDS2017 days. | [Split construction](../docs/training-corpus.md) · [Frozen build receipt](../benchmarks/training-corpus-v1.reference.json) |
| Measured calibration diagnostics | Seven Phase 17 candidates scored the same 458,527 calibration flows at fixed cutoffs. The always-benign classifier reached 99.517% accuracy with zero attack recall. Isolation Forest fitted on 738,000 benign training rows. | [Calibration results and scope](../docs/model-candidates.md#calibration-diagnostics) · [Candidate receipt](../benchmarks/model-candidates-v1.reference.json) |
| Registered protocol and calibration outcome | Phase 18 fixed a 0.1% benign false-alert budget and 10% recall nomination floor. Zero candidates met both requirements on the single calibration day. The highest-ranked candidate caught 10 of 2,216 attacks. Capture-level uncertainty requires independent recording groups. | [Protocol and results](../docs/evaluation-protocol.md) · [Selection receipt](../benchmarks/calibration-selection-v1.reference.json) |
| Measured development diagnostics | Phase 19 compared frozen candidates on 702,891 flows from one held-out CIC-IDS2017 day. The matched-size pooled Random Forest gained 0.916 points of recall and exceeded the false-alert cap. The test supports descriptive, capture-separated evidence. | [Development results](../docs/phase19-evaluation.md) · [Evaluation receipt](../benchmarks/phase19-evaluation-v1.reference.json) |
| Serving verified by fixtures | Phase 20 binds inferred scores to the frozen seven-feature contract, artifact, comparison, and cutoff. The serving registry records changes and preserves each capture's recorded configuration. Qualification remains pending. | [Serving and verification guide](../docs/qualified-serving.md) · [Managed-job fixtures](../tests/test_serving_api.py) |
| Inconclusive external confirmation | TRUST Lab qualification could not establish verified input fingerprints, feature parity, and original recording support under the frozen protocol. Zero external rows were scored and promotion remains pending. | [Qualification receipt](../benchmarks/phase19-external-qualification-v1.json) |
| Confirmatory scoring verified by fixtures | The independent runner checks nomination, reviewed input fingerprints, measurement parity, and original recording support. It applies the frozen cutoff and generates the capture-group evidence used by the promotion gate. Synthetic results validate the workflow. | [Independent scoring protocol](../docs/phase19-evaluation.md#confirm-a-qualified-nominee-on-independent-data) · [Fixture tests](../tests/test_independent_confirmation.py) |
| Comparison verified | Phase 21 renders the frozen 702,891-flow development results and scores compatible uploads on a shared population. A local labeled CSV and an unlabeled PCAP reproduced offline decisions for all seven research artifacts and the deployed primary. | [Verification and export](../docs/model-comparison.md#verification) |
| Frontend behavior verified | Phase 22 passed Chrome keyboard, touch, focus, and reduced-motion checks. Before-and-after frame intervals and replay responsiveness were measured with the same 10,000-flow synthetic capture on one machine. | [Frontend motion checks](../docs/frontend-motion.md#measured-before-and-after) |
| Research snapshot | Phase 23 freezes the reproducible source, study receipts, and fitted inputs. The paper's generated exhibits use the frozen reports. The deployment record ties the demo to an isolated Intel runtime on the same physical Mac. | [Release and evidence](../release/phase23/README.md) · [Venue requirements](venue-check.md) |
| Planned | Increasing the number of independent training sources improves external recall at the same row budget and a predeclared false-alert limit. | [Prospective study](manuscript.tex) |
| Planned | Increasing training size improves results within a fixed source mixture. | [Prospective study](manuscript.tex) |
| Planned | The expanded detector and its deployed build reproduce on a second environment. | [Existing qualification workflow](../docs/operator-guide.md) |

## Changes to record by phase

| Phase | Research record to update |
| --- | --- |
| 13 | Correctness changes and regression fixtures that alter feature extraction, labels, or inference behavior. Preserve the RC1 baseline for comparison. |
| 14 | Recorded publisher links, citation and reuse terms, dataset versions, capture families, label limitations, and the expansion baseline. See the [dataset inventory](../docs/dataset-inventory.md). |
| 15 | Versioned shared feature units, label mappings, recording IDs, per-source exclusions, and parity results. See the [shared flow contract](../docs/shared-flow-contract.md). |
| 16 | Recorded the train, calibration, and development-test split assignments, output checksums, deduplication counts, and per-source label counts. See the [training corpus](../docs/training-corpus.md). |
| 17 | Recorded model settings, seed, fit cohorts, artifact and score hashes, compute measurements, and fixed calibration metrics. See the [candidate report](../docs/model-candidates.md). |
| 18 | Recorded the dated protocol and reproduced calibration-only model selection. See the [frozen protocol](../benchmarks/evaluation-protocol-v1.json). |
| 19 | Recorded per-file development results, controlled training contrasts, resource measurements, failure cases, and the independent admission outcome. See the [evaluation record](../docs/phase19-evaluation.md). |
| 20–22 | Serving fingerprints, runtime equivalence checks, model comparison exports, and evidence for any analyst-workflow claims. |
| 23 | Frozen source and model artifacts, reproducibility instructions, and evidence from a second environment. Select a venue and check its current author, artifact, and disclosure requirements before submission. |

When a phase changes a scientific claim, update its ledger status and link to the measured result. Keep prospective claims in the planned-study section until their checks pass. Preserve prior evaluation outputs with their original artifact identities.

Phase 13 changes feature extraction for affected Ethernet captures and changes the metric denominator for files with placeholder labels. Future runs should record the runtime contract version with the model fingerprints and report the number of eligible labeled flows. The RC1 table retains its original inputs, model artifacts, and recorded runtime.

To repeat the Phase 13 CSV regression, freeze the checkout to a fresh manifest using the RC1 inference artifacts. Run `python3.13 -m src.validate_release evaluate` with that manifest, the pinned CSV, and a fresh output file. Compare `dataset.sha256` and the `confusion_matrix` in each entry under `deployment_signals` and `comparison_models` with the RC1 report. The manifest and detector runtime identify the new run.

## Verify and build the manuscript

Verify the checked-in table from the repository root with Python 3.13.

```bash
python3.13 research/render_rc1_results.py --check
```

The renderer checks that each model's confusion counts cover the pinned labeled population. Run it without `--check` to regenerate the table from the frozen RC1 report. Reproduce the underlying inference separately using the original frozen inputs and the existing validation command. [Independent validation instructions](../README.md#independent-release-validation)

With a TeX distribution and `latexmk` installed, compile from this directory.

```bash
cd research
latexmk -pdf manuscript.tex
```
