# ArgusIDS training corpus v1

Phase 16 builds a reproducible development corpus from the eight original CIC-IDS2017 full-flow CSVs and the qualified March 1 CSE-CIC-IDS2018 CSV. The build plan pins the source files, shared feature contract, recording-day assignments, and training quotas. [Build plan](../benchmarks/training-corpus-v1.json) · [Shared flow contract](shared-flow-contract.md) · [Phase 15 qualification receipts](../benchmarks/shared-flow-contract-v1.reference.json)

## Build the corpus

Run from the repository root with Python 3.13 and the pinned benchmark dependencies. Place the original 2017 CSVs directly under `data/raw/` and the March 1 CSV under `data/raw/cse-cic-ids2018/`. Use the publisher file names in the plan. [Acquisition instructions](dataset-inventory.md#verify-the-inventory-and-acquire-files) · [Benchmark dependencies](../requirements-benchmark.txt)

```bash
python -m src.training_corpus --raw-dir data/raw --output-dir data/processed/netraids-corpus-v1
```

The command uses `benchmarks/training-corpus-v1.json` by default. The builder stages records and candidate selection in SQLite. It publishes `train.csv`, `calibration.csv`, `development_test.csv`, and `manifest.json` together after validation. Each split row retains its source and original logical CSV record ordinal. The manifest binds the inputs, partition assignments, output checksums, and counts by source and label. Build into a fresh directory for a repeat run. [Reference manifest](../benchmarks/training-corpus-v1.reference.json)

## Recording-day assignments

| Partition | CIC-IDS2017 recording days | CSE-CIC-IDS2018 recording days |
| --- | --- | --- |
| Train | July 3, 4, and 5 | March 1 |
| Calibration | July 6, both files | — |
| Development test | July 7, all three files | — |

Files and derivative views of a recording day belong to the same group. The planned training budget is 900,000 eligible rows, within the five- to sixfold range defined for the deployed RC1 forest. The source quotas are applied after training redundancy is removed. [Baseline definition](dataset-inventory.md#training-size-baseline)

| Training source | Benign quota | Attack quota |
| --- | ---: | ---: |
| CIC-IDS2017 | 623,000 | 127,000 |
| CSE-CIC-IDS2018 | 115,000 | 35,000 |

## Row identity and overlap

The source digest and CSV ordinal identify a record in an input file. The manifest tracks identical native CSV records as a separate diagnostic. The March 1 export has offset-free timestamps and lacks both endpoint columns, so equal records can still represent distinct traffic.

The native comparison hashes the ordered schema and parsed cells, with the label evaluated separately. An exact native match across partitions blocks publication. A native training record with conflicting canonical labels is excluded from training. Conflicts within a held-out partition block publication until the ground truth is resolved.

Training redundancy uses the five measured integers and the canonical label. The two rate features are derived from those integers. Equal measurement vectors with different labels can remain separately represented and are counted as ambiguous to the shared feature set. Equal feature-and-label rows retain one representative, with 2018 then 2017 as the declared source priority and capture group, file, and row ordinal as deterministic tie-breaks. Ranking by the plan’s seeded SHA-256 hash selects the training budget. Calibration and development test keep their eligible population. Cross-partition feature overlap describes recurring measurements. Capture lineage determines recording independence.

The development test evaluates a held-out CIC-IDS2017 day after pooling training data from two collections. Evaluation on 2018 traffic requires a separate 2018 recording. TRUST Lab remains sealed for confirmatory evaluation. [External evaluation reservation](dataset-inventory.md#reserved-external-evaluation) · [Research protocol roadmap](roadmap.md#phase-18--freeze-the-evaluation-and-selection-protocol)

## Measured corpus counts

| Partition | Rows | Benign | Attack |
| --- | ---: | ---: | ---: |
| Training | 900,000 | 738,000 | 162,000 |
| Calibration | 458,527 | 456,311 | 2,216 |
| Development test | 702,891 | 413,974 | 288,917 |

The training groups had 1,991,465 structurally eligible rows. The build excluded 10 conflicting native rows and removed 638,481 repeated measurement-and-label rows, leaving 1,352,974 training candidates before the quota. The selected training corpus contains 750,000 CIC-IDS2017 and 150,000 CSE-CIC-IDS2018 rows, equivalent to 5.51× the deployed forest’s 163,315 fitted rows. The 2018 training attacks in this build are Infiltration, so tests of source diversity must account for the attack-family composition. [Candidate and selected counts by label](../benchmarks/training-corpus-v1.reference.json)

The development test contains 121,335 rows whose feature vectors also appear in the selected training partition. The builder found zero exact native matches across partitions. Both facts matter when interpreting capture-separated performance. Benchmark scores and threshold tuning follow in later phases.
