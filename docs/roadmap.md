# NetraIDS phase history and roadmap

Use the phase history to trace a regression to the feature, code, and check that introduced it. Phases 1–12 record the implemented work through NetraIDS 2.2.0 RC1. The current checkout includes the completed Phase 13. Phases 14–23 are planned. The research record holds the manuscript, the evidence behind its claims, and the measurements to add as each phase closes. [Operator guide](operator-guide.md) · [Pre-Phase 13 audit](../reports/repository_audit_2026-11-24.md#phase-by-phase-review-map) · [Research record](../research/README.md)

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

Research publisher-hosted datasets and catalog versions, citations, reuse and redistribution terms, testbed and capture families, flow schema, label quality, and acquisition size. Measure the current corpus baseline used for the expansion target. Screen for compatible data and reserve independent capture families for the final evaluation.

**Done when** each shortlisted source has a verified publisher record, a reproducible acquisition path, an inclusion decision with reasons, and an estimated usable population. Record which datasets can be shared with the paper’s artifact package.

### Phase 15 — Shared feature and label contract

Build source-specific adapters for an agreed set of flow features. Define extraction semantics, units, timestamps, label mapping, missing values, and exclusions. Retain dataset and capture IDs so every accepted row can be traced to its source. Keep exporter differences visible in the parity report.

**Done when** a versioned contract and parity fixtures demonstrate compatible semantics, and each adapter reports accepted and excluded row counts by reason and label.

### Phase 16 — Versioned training corpus and splits

Assemble the pooled corpus with streaming processing and duplicate detection. Group captures and derivative recordings before assigning train, calibration, and test partitions. Aim for **5–6× the eligible training rows** from the agreed baseline, counted after contract validation and deduplication. Report the measured size and any shortfall explicitly.

**Done when** the build reproduces source digests, grouped split assignments, deduplication counts, and per-source and class totals. Confirmatory test groups are sealed before tuning.

### Phase 17 — Train comparable candidates

Train Random Forest, Isolation Forest, thresholded Linear Regression, Logistic Regression, a deep neural baseline, and a boosted-tree candidate. Include an always-benign baseline. Use a common eligible evaluation population with training-only transforms and document model-specific training rules, including benign training for the Isolation Forest baseline.

**Done when** every candidate has reproducible settings, a seed, fitted preprocessing, training and validation receipts, runtime and memory measurements, and an artifact fingerprint.

### Phase 18 — Freeze the evaluation and selection protocol

Set the maximum benign false-alert rate, minimum useful recall gain, threshold calibration rules, candidate selection and tie-break rules, and how to compute uncertainty over capture groups. Specify accuracy, precision and recall, false alerts, confusion counts, compute costs, and the treatment of sparse groups before examining sealed tests.

**Done when** the dated protocol captures the experiment and decision criteria. Choose thresholds and rank candidates using development and calibration data for a single confirmatory evaluation of the selected operating points.

### Phase 19 — Run the independent and scaling experiments

Score the sealed capture groups with the frozen candidates and thresholds. Compare single-source and multi-source training at the same row budget, then compare different training sizes within the same source mixture. Publish per-capture and per-testbed scores, uncertainty, failure cases, and resource costs. Include the frozen RC1 baseline where the task and population support a fair comparison.

**Done when** the saved reports reproduce, disclose coverage and failed criteria, and show whether a candidate meets the prespecified operating requirements. A failed evaluation is recorded as a result and leaves promotion pending.

### Phase 20 — Serve the qualified primary detector

Package the selected model with its fitted preprocessor, documented threshold, feature contract, and provenance. Extend the current lifecycle workflow so an eligible candidate can be shadowed, promoted, and rolled back without changing the recorded identity of prior analyses.

**Done when** serving and offline inference agree on the same fixture, and the registry records who changed the model, what changed, and the reason. Promotion requires the evidence defined in Phases 18 and 19.

### Phase 21 — Expand the model comparison workspace

Show the primary detector and all benchmarked candidates, including Random Forest, Isolation Forest, Linear Regression, and Deep Learning. Let analysts compare scores on the same labeled population, inspect recall and false-alert rates alongside accuracy, and see thresholds and eligible denominators. Per-upload charts show measured accuracy where ground truth exists and prediction distributions for unlabeled captures.

**Done when** each chart and export identifies the capture or split, scored population, model fingerprint, and threshold, and the values agree with the evaluation report.

### Phase 22 — Design and test richer frontend motion

Extend the radar and pipeline story with scroll-driven transitions that visualize how a capture becomes flow evidence, incidents, and replay. Use motion to show changes in selection and time. Keep the analyst controls immediately usable with a keyboard, on touchscreens, and with reduced motion enabled.

**Done when** browser checks cover standard and reduced motion, mobile and desktop layouts, focus, and core analyst tasks. Record frame timing and responsiveness on a representative capture before and after the changes.

### Phase 23 — Reproduce, freeze, and prepare the paper

Freeze the qualified source, data and split manifests, model files, evaluation outputs, and deployment fingerprints. Reproduce the main results and exercise the deployment on a second environment. Update the manuscript’s methods, tables, figures, limitations, and artifact instructions from the evidence ledger. Check the target venue’s submission, artifact, and disclosure requirements when preparing the paper.

**Done when** a reviewer can identify and rerun the exact experiment, use the reproducible demo, and trace the paper’s quantitative claims back to saved evidence. [Manuscript](../research/manuscript.tex) · [Research checklist by phase](../research/README.md#changes-to-record-by-phase)

## Keep the history current

When a phase closes, record the shipped behavior, affected entry points, test commands, and evidence or remaining gaps here. Update the research ledger when a phase changes a scientific claim or the method used to measure it. Keep older frozen evidence with the source and model identities originally tested. [Research ledger](../research/README.md#evidence-ledger) · [RC1 release record](../release/README.md)
