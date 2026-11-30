# NetraIDS phase history and roadmap

Use the phase history to trace a regression to the feature, code, and check that introduced it. Phases 1–12 record the implemented work through NetraIDS 2.2.0 RC1. The Phase 23 snapshot freezes the Phase 20 serving workflow, Phase 21 comparison workspace, Phase 22 frontend motion, and the research results. Independent confirmation remains inconclusive and promotion is pending. [Phase 23 snapshot](../release/phase23/README.md) · [Operator guide](operator-guide.md) · [Research record](../research/README.md)

## Phases 1–12 implementation history

| Phase | What shipped | Where to check if it breaks |
| --- | --- | --- |
| **1. Animated dashboard** | Built the NetraIDS capture workspace, network radar hero, scroll-driven detection pipeline story, pointer effects, light and dark themes, responsive layout, and reduced-motion support. | Open **Captures**, follow the detection pipeline, and scroll through its chapters. Compare desktop pointer behavior, mobile layout, and system reduced motion. [Radar](../frontend/src/NetworkRadar.jsx) · [Scroll story](../frontend/src/PipelineStory.jsx) · [Cursor](../frontend/src/SignalCursor.jsx) · [Chrome smoke](../scripts/browser_smoke.mjs) |
| **2. Flow evidence** | Added server-paginated flow search and signal filters, coverage and provenance, a behavioral timeline linked to contributing flows, and an inspector for the exact original row. Completed captures use indexed SQLite evidence. | Analyze a capture, open **Flow evidence**, filter the rows, and inspect a flow linked from a behavioral event. Check that the inspector shows the same row and returns focus on Escape. [Evidence workspace](../frontend/src/FlowEvidence.jsx) · [SQLite store](../src/evidence_store.py) · [API tests](../tests/test_evidence_api.py) |
| **3. Background capture analysis** | Moved dashboard captures and samples into bounded private jobs with upload progress, queue stages, cancellation, session-specific status and downloads, and recovery after a refresh once the job ID was known. | Start a capture, browse during processing, refresh, and check progress or cancellation. A backend restart or result expiry requires a new analysis. For a lost initial submission response, see the Phase 13 changes. [Job manager](../src/analysis_jobs.py) · [Browser job hook](../frontend/src/useAnalysisJobs.js) · [Job tests](../tests/test_jobs_api.py) |
| **4. CSV and PCAP feature contract** | Standardized feature aliases and units, normalized timestamps to UTC, separated observed packet counts from median-imputed model inputs, and checked parity between CSV and PCAP-derived features. | Compare the duration, packet counts, and timestamps for the same traffic in CSV and PCAP. Check the source exporter and units if columns match but scores differ. [Flow contract](../src/flow_contract.py) · [Converter](../src/pcap_converter.py) · [Parity tests](../tests/test_extractor_contract.py) |
| **5. Reproducible benchmark** | Versioned the CIC-IDS2017 sample and capture-separated split. The reference model and fitted medians use 93,323 flows from six training captures. The DDoS and PortScan test captures contribute 32,000 held-out flows. The reference publishes confusion counts and 95% Wilson intervals. | Run `python3.13 -m src.benchmark_captures --verify` in the pinned benchmark environment. Check the sample checksum, split manifest, and dependency pins if scores drift. [Dataset manifest](../benchmarks/cicids2017-v1.json) · [Reference report](../benchmarks/cicids2017-v1.reference.json) · [Commands](../README.md#reproduce-the-reference-benchmark) |
| **5.2. Three-model comparison** | Added benchmark graphs and per-upload comparison for Random Forest, thresholded Linear Regression, and a feed-forward neural network. Measured accuracy uses usable ground truth. Unlabeled PCAPs and CSVs show prediction distributions. | In **Evaluation**, check **Model accuracy benchmark** and **Capture model comparison**. Verify the fitted comparison bundle if the per-file charts are unavailable. Run `python3.13 -m src.compare_benchmark_models --verify` for the benchmark. [Comparison code](../src/capture_model_comparison.py) · [Dashboard instructions](../README.md#compare-model-accuracy) |
| **6. Detection policy** | Versioned and fingerprinted deployed thresholds and model artifacts. Showed each signal’s eligible population, recall, benign false-alert rate, uncertainty intervals, and learned-model disagreements. Added downloadable evaluation evidence. | Open **Evaluation → Detection policy** and compare decision rules, flow denominators, and the capture and policy fingerprints in the exported JSON. [Policy](../src/detection_policy.py) · [Metrics](../src/detection_policy_metrics.py) · [Regression tests](../tests/test_detection_policy_metrics.py) |
| **7. Incident correlation** | Grouped related flows and overlapping behavioral events into incidents, exposed grouping reasons and linked evidence, and stored an append-only history of analyst outcomes and notes. | Open **Incidents**, inspect why flows were grouped, follow a link to the original row, and save an outcome. Read Phase 13 if the problem involves a draft while another capture finishes. [Correlation](../src/incident_correlation.py) · [Feedback store](../src/incident_store.py) · [Correlation tests](../tests/test_incident_correlation.py) |
| **8. Capture replay** | Indexed recorded flows into UTC minute windows, added keyboard-accessible scrubbing and playback, and synchronized replay with the flows and findings in each window. | In **Replay**, seek away and return to the same UTC window. Compare counts and flow IDs. Check timestamp coverage when a flow appears in evidence but outside the indexed timeline. [Replay store](../src/replay_store.py) · [Replay API tests](../tests/test_replay_api.py) |
| **9. Telemetry and integrations** | Added operator-authorized read-only CSV snapshot import, session deduplication, downloadable redacted NDJSON, and idempotent publication to a local SIEM outbox with bounded retries. | In **Integrations**, enter the configured operator token, load snapshots, and import a finished CSV. The app opens **Captures** to show the accepted job. Repeat import and publication to check deduplication. [Operator setup](operator-guide.md#enable-operator-controls-feeds-and-an-outbox) · [Integrations tests](../tests/test_integrations_api.py) · [SIEM export tests](../tests/test_siem_export.py) |
| **10. Model lifecycle** | Added capture drift against a versioned reference, an installed Random Forest challenger running in shadow mode, and an operator registry for audited promotion and rollback. Analysis records carry the model revision they ran with. | In **Model lifecycle**, load operator controls and select a shadow model. Run a fresh capture to see comparisons. After promotion or rollback, verify the new revision and artifact fingerprint on another fresh capture. [Lifecycle registry](../src/model_lifecycle.py) · [Drift reference](../benchmarks/capture-drift-v1.json) · [Lifecycle tests](../tests/test_model_lifecycle_api.py) |
| **11. Deployment and reliability** | Added pinned build inputs, a same-origin container and Compose configuration, CI, liveness and readiness probes, structured request logs, metrics, and browser, accessibility, queue load, and restart smoke checks. | Check `/livez`, `/readyz`, and `/metrics`, then run the smoke checks on a clean deployment. The verified native smoke used a small fixture. The frozen RC1 container still needs an exercised Docker build and run. [CI workflow](../.github/workflows/ci.yml) · [Smoke commands](../README.md#verify-a-clean-deployment) · [RC1 deployment evidence](../release/README.md#deployment-exercised) |
| **12. Independent validation and release** | Froze the RC1 source and model fingerprints, ran offline evaluation on 457,044 labeled ASEADOS-SDN-IoT flows, verified a separate managed-upload and replay deployment receipt, and documented the operator demo. | Extract the RC1 source archive before verifying the historical manifest. The external run recorded zero attack recall for both the deployed Random Forest and binary classifier. Isolation Forest achieved 17.450% recall at a 14.346% benign false-alert rate. [Release artifacts and results](../release/README.md) · [Reproduction commands](../README.md#independent-release-validation) |

Use a labeled compatible CSV to investigate measured accuracy and a PCAP to investigate extractor behavior, predictions, and replay. The three-model comparison bundle, the deployed models, and the Phase 5 benchmark each have their own artifacts. Match the capture digest, runtime contract, model fingerprint, and policy version before comparing results across runs. [Accuracy and provenance](../README.md#compare-model-accuracy) · [Flow data contract](../README.md#flow-data-contract)

## Phases 13–23 roadmap

### Phase 13 — Repair the audit blockers

**Complete.** Made the private job queue the capture entry point and retired the old routes with HTTP 410. Added owner-scoped submission IDs so an accepted upload can be recovered if its response is lost. Fixed inflated PCAP payload lengths from Ethernet padding and removed exact placeholder labels from evaluation. Retained unsaved incident review drafts in the current tab when a new job finishes.

**Evidence.** The Python suite passed 183 tests and 90 subtests, and the frontend passed 13 tests. Chrome recovered a dropped acceptance response and restored the incident draft. The bundled benign PCAP produced 650 flows under extractor v2. All six confusion matrices on the pinned external CSV matched RC1 with the same model artifacts. [Managed API](../api.py) · [Job recovery](../frontend/src/useAnalysisJobs.js) · [Extractor parity](../tests/test_extractor_contract.py) · [Research evidence](../research/README.md#evidence-ledger)

### Phase 14 — Multi-dataset inventory

**Complete.** Cataloged 11 dataset variants with publisher sources, acquisition paths, reuse terms, schema and label risks, population estimates, and capture lineage. CSE-CIC-IDS2018 is the first expansion candidate. TRUST Lab is reserved for the primary independent evaluation, pending contract and session-provenance checks. ASEADOS-SDN-IoT remains the pinned regression dataset.

**Evidence.** The deployed RC1 forest fit 163,315 flows, giving a target of 816,575–979,890 eligible training flows after validation, deduplication, and splitting. Verified AWS listing metadata for ten processed CSE-CIC-IDS2018 objects. Phase 15 qualifies the file contents and feature contract. Phase 16 measures the eligible training population. [Dataset inventory](dataset-inventory.md) · [Inventory verifier](../src/dataset_inventory.py) · [Research ledger](../research/README.md#evidence-ledger)

### Phase 15 — Shared feature and label contract

**Complete.** Versioned a shared seven-feature training contract and implemented CIC-IDS2017 and CSE-CIC-IDS2018 adapters. Both emit a uniform feature order, source-specific labels, capture-day grouping, and row-level provenance. Each source report includes its fingerprint, accepted classes, exclusions, and timestamp coverage.

**Evidence.** Verified synthetic parity, audited eight local CIC-IDS2017 CSVs and one official CSE-CIC-IDS2018 file, and recorded 3,152,883 structurally eligible rows before deduplication and splitting. The other source candidates retain their Phase 14 status until their data is qualified. [Shared flow contract](shared-flow-contract.md) · [Source reports](../benchmarks/shared-flow-contract-v1.reference.json) · [Parity fixtures](../tests/test_training_flow_contract.py)

### Phase 16 — Versioned training corpus and splits

**Complete.** Built the pooled corpus from SHA-256-pinned inputs, assigned whole recording days to development partitions, and added training deduplication, deterministic cohort quotas, and cross-partition overlap checks. The independent families in the inventory remain sealed.

**Evidence.** Published 900,000 training flows from the two qualified source collections, 458,527 calibration flows, and 702,891 development-test flows. The training cohort is 5.51× the deployed baseline, with all planned quotas met. The receipt records the exact source and output digests, duplicate counts, feature overlap, and per-source classes. [Training corpus](training-corpus.md) · [Frozen split plan](../benchmarks/training-corpus-v1.json) · [Reference manifest](../benchmarks/training-corpus-v1.reference.json)

### Phase 17 — Train comparable candidates

**Complete.** Fitted Random Forest, benign-only Isolation Forest, thresholded Linear Regression, Logistic Regression, a neural baseline, Histogram Boosted Trees, and an always-benign baseline. Every candidate used a training-only fit and scored the same 458,527 calibration flows at a documented fixed cutoff.

**Evidence.** The receipt records corpus and code digests, seeds, preprocessing, confusion counts, artifact and score hashes, fit and scoring time, and peak process memory. The Phase 16 development test and reserved external families remain sealed. [Candidate results](model-candidates.md) · [Research receipt](../benchmarks/model-candidates-v1.reference.json)

### Phase 18 — Freeze the evaluation and selection protocol

**Complete.** Froze the 0.1% benign false-alert cap, 10% recall nomination floor, deterministic tie-breaks, 5-point minimum recall gain in the matched-size comparison, and paired capture-group uncertainty requirements before scoring any holdout with the new candidates.

**Evidence.** All candidate artifacts and calibration score fingerprints were verified. The highest-ranked candidate detected 10 of 2,216 attacks at 426 false alerts among 456,311 benign flows. Zero candidates met the nomination requirements. The locked cutoffs are available for later evaluation. [Evaluation protocol](evaluation-protocol.md) · [Calibration selection receipt](../benchmarks/calibration-selection-v1.reference.json)

### Phase 19 — Run the independent and scaling experiments

**Development evaluation complete.** Scored seven candidates at the Phase 18 cutoffs on 702,891 flows from July 7. Ran the 900,000-row single-source versus pooled Random Forest comparison and the 450,000 versus 900,000 pooled-size comparison. The matched-size gain was 0.916 percentage points and both full-size arms exceeded the benign false-alert cap.

**Independent outcome.** TRUST Lab admission remains inconclusive before scoring because exact CSV fingerprints, feature parity, and original recording membership could not be verified. The independent scoring runner is implemented and verified on synthetic recording groups. Phase 18 selected zero nominees and promotion remains pending. [Development and scaling results](phase19-evaluation.md) · [Independent scoring runner](phase19-evaluation.md#confirm-a-qualified-nominee-on-independent-data) · [External qualification](../benchmarks/phase19-external-qualification-v1.json)

### Phase 20 — Serve the qualified primary detector

**Serving workflow implemented.** A verified candidate bundle contains the fitted estimator and its preprocessing, the locked comparison and cutoff, the ordered feature contract, and the frozen evidence fingerprints. The lifecycle workspace records an operator name, reason, timestamp, and before-and-after model identities. Managed captures retain the serving revision and fingerprints used at analysis time. Shadow scores include coverage, exclusions, and disagreement counts. [Serving guide](qualified-serving.md)

**Promotion pending.** Phase 18 nominated zero candidates and Phase 19 independent admission remains inconclusive. The existing detector supplies primary findings while installed research candidates can score in shadow mode. [Evaluation protocol](evaluation-protocol.md) · [Independent outcome](phase19-evaluation.md)

### Phase 21 — Expand the model comparison workspace

**Implemented.** Evaluation shows the deployed primary and all seven frozen research models and baseline. The development benchmark uses the saved Phase 19 results. Current Capture evaluates the same eligible rows for each model and shows ground-truth metrics where usable labels exist. Unlabeled captures show prediction counts. The charts and JSON export identify the population, model artifacts, and decision cutoffs. [Comparison workspace](model-comparison.md)

**Verified.** The benchmark view matches the frozen 702,891-flow development evaluation. All eight model rows matched offline prediction counts and labeled confusion counts on the same 127 eligible CSV flows. The benign PCAP comparison matched offline distributions across 650 eligible flows. [Benchmark and upload tests](../tests/test_model_comparison_api.py) · [Verification details](model-comparison.md#verification)

### Phase 22 — Design and test richer frontend motion

**Implemented.** The radar and five-part scroll story show packet grouping, detection, flow evidence, incidents, and replay. Chapter actions move focus to the corresponding workspace, and an example replay scrubber changes the illustrated minute. Analysts can follow the actual replay playhead and see selected incidents and flow rows. Reduced motion keeps the selections and disables scroll-driven animation. [Frontend motion guide](frontend-motion.md)

**Verified.** Chrome passed desktop, touch, keyboard, and live reduced-motion checks. On the 10,000-flow timing fixture, story p95 frame interval was 16.7 ms and replay seek p95 was 50.0 ms. The before-and-after record includes frame coverage and renderer task time. [Timing and reproduction](frontend-motion.md#measured-before-and-after)

### Phase 23 — Reproduce, freeze, and prepare the paper

**Implemented.** The research snapshot freezes the source, corpus identity, fitted artifacts, evaluation and admission receipts, and checksums. The reproduction receipt documents a fresh corpus and model rebuild and the recalculated calibration and development results. The deployment receipt binds the demo to its tested runtime and served assets. [Release guide](../release/phase23/README.md)

**Paper preparation.** The manuscript includes reproducible tables and a scaling figure, the failed nomination and fixed-cost criteria, and the limits of the historical and current evaluations. The venue check records artifact and disclosure requirements for author review. [Manuscript](../research/manuscript.tex) · [Venue requirements](../research/venue-check.md)

## Keep the history current

When a phase closes, record the shipped behavior, affected entry points, test commands, and evidence or remaining gaps here. Update the research ledger when a phase changes a scientific claim or the method used to measure it. Keep older frozen evidence with the source and model identities originally tested. [Research ledger](../research/README.md#evidence-ledger) · [RC1 release record](../release/README.md)
