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
| Planned | Increasing the number of independent training sources improves external recall at the same row budget and a predeclared false-alert limit. | [Prospective study](manuscript.tex) |
| Planned | Increasing training size improves results within a fixed source mixture. | [Prospective study](manuscript.tex) |
| Planned | The expanded detector and its deployed build reproduce on a second environment. | [Existing qualification workflow](../docs/operator-guide.md) |

## Changes to record by phase

| Phase | Research record to update |
| --- | --- |
| 13 | Correctness changes and regression fixtures that alter feature extraction, labels, or inference behavior. Preserve the RC1 baseline for comparison. |
| 14 | Publisher links, citation and reuse terms, dataset versions, capture families, and label limitations. |
| 15 | Canonical feature units and meanings, accepted label mappings, exclusions, and parity results. |
| 16 | Train, calibration, and test manifests. Include deduplicated counts by source and class, split assignments, and data checksums. |
| 17 | Model settings, seed, training population, artifact hashes, and the comparison against always-benign. |
| 18 | A timestamped protocol defining the candidate selection rule, false-alert budget, minimum recall gain, uncertainty method, and comparison runs. Freeze it before looking at sealed test results. |
| 19 | Per-capture and per-testbed counts, failures, matched-size and source-diversity comparisons, resource measures, and reproducibility notes. |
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
