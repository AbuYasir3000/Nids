# NetraIDS source and release audit

Reviewed November 24, 2026. The audit covers the current working tree, including the uncommitted Phase 1–12 implementation on Git base `17a9eb8`. Before this report was written, the inventory contained 189 tracked or unignored files and 26,922 lines of code and runtime configuration. The source inventory at the end lists 151 source, test, and configuration files with their line spans. Code walkthroughs covered the frontend, API, persistence, models, experiments, tests, build, and release tooling. Generated dependency and release artifacts were checked structurally. Data and model binaries were assessed through their schemas, fingerprints, and evaluation results. Third-party package internals and advisory coverage remain outside this review.

**Release assessment.** NetraIDS is a reproducible research and analyst-workflow application on the tested local runtime. The release evidence supports keeping it at RC1. Both deployed classifiers missed every labeled attack on the separate testbed. The product also retains a legacy ingestion path that can bypass its strongest isolation and availability controls. Model quality, trustworthy input handling, and the legacy execution boundary have the highest priority.

## System model

```mermaid
flowchart LR
    A[React capture upload or read-only feed] --> B[Session-scoped API job]
    B --> C[Bounded queue and private spool]
    C --> D[CSV normalization or offline PCAP extraction]
    D --> E[Active models and behavioral rules]
    D --> F[Optional comparison bundle and shadow forest]
    E --> G[SQLite flow evidence and CSV results]
    F --> G
    G --> H[Evidence, incidents, and replay]
    G --> I[Evaluation JSON and redacted SIEM export]
    J[Operator controls] --> K[Model lifecycle registry]
    K --> E
```

- The supported web path starts at `frontend/src/App.jsx` and uses `useAnalysisJobs.js`. `api.py` mounts `/jobs`, and `src/analysis_jobs.py` owns admission, private sessions, the worker, result leases, expiry, and recovery. The process executes one job at a time with room for five active jobs. The worker also has a separate total-record limit.
- `src/pcap_converter.py`, `src/cic_compat.py`, and `src/flow_contract.py` turn packet captures or compatible flow CSVs into consistently named features and separately observed evidence. `src/hybrid_detector.py` makes learned decisions. `src/traffic_features.py` derives source and target minute signals. Missing packet evidence and imputed model inputs have different meanings.
- Each managed result contains a CSV and an indexed SQLite database. Incident correlation associates flows with related source or target windows and stores the reasons. Feedback is appended to the private result. Replay queries the recorded minute and original flow order. SIEM output emits a reduced incident-level schema. User capture sessions expire after one hour or on process restart, while the operator registry can persist.
- The **active Random Forest v3**, the **Phase 5 benchmark forest**, and the **Random Forest in the per-capture comparison bundle** serve different roles. The active detector also uses an Isolation Forest and an optional binary model. The comparison bundle includes Linear Regression and Deep Learning. Phase 5 trains on six capture groups and holds out two. Phase 12 evaluates the frozen deployed models and comparison bundle on an independent corpus.
- Phase 10 saves active and shadow artifact identifiers with revisions. Capture inference takes a model snapshot when analysis starts. Phase 11 packages the dashboard and API together, adds liveness and readiness probes, and records route-level timing and queue counters. Phase 12 freezes the source and trusted model hashes and produces separate offline and deployment evidence.

## Priority findings

P1 identifies a release blocker or a major correctness, availability, or workflow failure. P2 identifies a material defect or evidence gap. P3 identifies a limitation or maintenance issue. Static findings cite the governing code. Measured findings state the check that supports them.

| ID | Priority | Finding and impact | Evidence |
| --- | --- | --- | --- |
| A01 | P1 | **The deployed learned classifiers missed every attack on the independent testbed.** On 457,044 ASEADOS-SDN-IoT flows, RF v3 and the binary classifier both detected 0 of 196,247 labeled attacks. Isolation Forest detected 34,246 attacks and flagged 37,415 benign flows, yielding 17.450% recall and a 14.346% benign false-alert rate. An always-benign classifier scores 57.062% accuracy on this corpus. Report the operating point and plan any calibration using separate captures. | Full corpus rerun matched the frozen report. [Release scores](../release/README.md#independent-results) · [Evaluation code](../src/validate_release.py#L78) |
| A02 | P1 | **Legacy ingest can monopolize the single-process API.** Legacy multipart routes invoke synchronous conversion and inference inside an async request handler. They bypass the managed queue. Upload or conversion limits apply after some expensive work, and evaluation can allocate a dense matrix over uncapped class cardinality. A large legitimate capture can delay health checks and queued work. Put heavy inference behind the bounded execution path and retire or isolate the remaining legacy routes. | [Legacy handler](../api.py#L745) · [Dense evaluation](../api.py#L423) · [Container command](../Dockerfile#L37) |
| A03 | P1 | **Legacy evidence lacks the managed ownership and retention contract.** Legacy captures create result files outside the managed spool. Download and evidence routes use the analysis identifier as the access credential, and the job sweeper does not expire those files. Apply owner scope, cache policy, and retention consistently to all analysis paths. | [Result write](../api.py#L682) · [Legacy evidence lookup](../api.py#L986) · [Legacy download](../api.py#L1127) · [Managed reap](../src/analysis_jobs.py#L245) |
| A04 | P1 | **Link padding can distort PCAP model features.** The extractor measures serialized TCP or UDP payload bytes, including Scapy link-layer padding. A benign check measured 18 bytes for a datagram with four payload bytes. This changes byte totals, lengths, rates, and derived features. Add padded-packet parity cases and use the true transport payload bounds. | [Payload measurement](../src/cic_compat.py#L44) · [Extractor parity test](../tests/test_extractor_contract.py#L100) |
| A05 | P1 | **Unknown ground truth can inflate attack counts.** The shared parser retains placeholder labels such as `Unknown` and `unlabeled`. Upload evaluation and comparison treat remaining non-benign labels as attacks. A four-row check containing three placeholders scored three attacks and zero unlabeled rows. Centralize missing label handling while retaining genuine attack families outside the model taxonomy. | [Label parser](../src/flow_contract.py#L112) · [Evaluation](../src/evaluation_metrics.py#L83) · [Policy measurements](../src/detection_policy_metrics.py#L95) · [Benchmark validation](../src/benchmark_dataset.py#L148) |
| A06 | P1 | **The browser can lose a job that the server accepted.** The initial submission response is the only source of the ID the client persists. If that response is lost after enqueue, the UI records failure with no ID to recover. Retrying can repeat work. An offline mock reproduced the lost client state. Introduce a session-scoped submission identity and reconcile uncertain acceptance. | [Client submission](../frontend/src/useAnalysisJobs.js#L286) · [API enqueue](../api.py#L1374) |
| A07 | P1 | **A Docker build from this local working tree is at risk of failing under its configured user.** On this Mac, `api.py` and several runtime modules are mode `0700`. The image copies them with default root ownership and then runs as UID 10001. Docker preserves local file permissions on copy. Inference from those verified modes and Docker behavior suggests the runtime user cannot read affected modules. Git checkouts and the normalized source archive can have different modes. Normalize ownership and permissions in the image and test Docker using the actual working-tree context. | Static file mode check. Container execution remains pending. [Dockerfile](../Dockerfile#L23) · [Docker COPY semantics](https://docs.docker.com/reference/dockerfile/#copying-from-the-build-context) |
| A08 | P1 | **Legacy model scores overstate the strength of their evaluation.** The original RF computes feature availability and medians before a random row split. IF inherits those medians before its benign split. RF v2/v3 improve split-time preprocessing, then refit the deployed artifact on the previously evaluated rows. Historical scores describe development conditions. Capture-level evaluation and training receipts should accompany any new deployed artifact. | [Original RF training](../src/train_random_forest.py#L68) · [Isolation Forest training](../src/train_isolation_forest.py#L79) · [RF v3 final fit](../src/train_rf_v3.py#L141) |

## API, queue, persistence, and exports

| ID | Priority | Finding and impact | Evidence |
| --- | --- | --- | --- |
| A09 | P2 | Managed capture budgets bound upload bytes, flow count, and result size. The parser can still materialize a wide CSV or very long text fields, and the output check runs after both result files are written. Post-analysis feedback has no cumulative size or record budget. Validate structural bounds earlier and account for ongoing writes. | [Managed parsing](../api.py#L322) · [Result write](../api.py#L697) · [Final size check](../src/analysis_jobs.py#L388) · [Feedback transaction](../src/incident_store.py#L147) |
| A10 | P2 | Sixteen retained terminal records can exhaust admission for up to an hour even when the worker is idle. The owner limit follows a disposable session token. This is workable for low-volume local use but needs separate active admission, retention, and fairness policies for a shared service. | [Configured record limit](../api.py#L1213) · [Manager admission](../src/analysis_jobs.py#L278) |
| A11 | P2 | Two feed imports can receive the same accepted job while staging is underway. If the original copy then fails, the shared job can disappear while the other client is polling. Existing tests cover successful concurrency and failed retries separately. Return a stable failure or publish shared acceptance after staging succeeds. | [Feed reservation](../src/analysis_jobs.py#L298) · [Upload cleanup](../src/analysis_jobs.py#L361) · [Integration tests](../tests/test_integrations_api.py#L97) |
| A12 | P2 | The CSV export writes raw input text for flow IDs, some metadata, and actual labels. Spreadsheet applications can interpret such fields as formulas. Offer a spreadsheet-safe export while preserving an explicitly machine-readable format. | [User-supplied metadata](../src/hybrid_detector.py#L289) · [CSV generation](../api.py#L697) |
| A13 | P2 | Legacy model errors can expose configured paths. The structured request logger omits sensitive detail, while uncaught exceptions still propagate through the framework’s error logging. Apply privacy rules to the complete response and logging pipeline. | [Model errors](../api.py#L142) · [Health response](../api.py#L204) · [Structured logs](../src/observability.py#L28) · [Log test scope](../tests/test_deployment_api.py#L38) |
| A14 | P2 | Readiness checks the result parent and whether the manager is open. The underlying worker spool can become inaccessible while the service still reports ready. The dashboard polls `/health` and enables uploads based on detector state alone. Verify actual job storage and present the analysis service’s readiness separately from queue saturation. | [Readiness](../api.py#L221) · [Manager snapshot](../src/analysis_jobs.py#L211) · [Dashboard poll](../frontend/src/App.jsx#L144) |
| A15 | P2 | The secondary `src.api:app` wrapper initializes `_detector` and reads an undefined `detector` in its route. Its probability helper also expects a binary positive class, while the active RF emits named classes. Retire this wrapper or explicitly support and test it. The root `api:app` is the deployed entry point. | [Legacy route](../src/api.py#L17) · [Positive-class selection](../src/hybrid_detector.py#L183) |
| A16 | P3 | The lifecycle registry uses an in-process lock. Running multiple processes against one registry creates a lost-update risk. Registry and SIEM writes sync file data before publishing, while metadata durability after a whole-host crash remains unverified. Candidate verification also hashes and deserializes via separate opens on trusted local storage. | [Candidate load](../src/model_lifecycle.py#L128) · [Registry write](../src/model_lifecycle.py#L234) · [Outbox publication](../src/siem_export.py#L145) |

## Models, feature contracts, and research validity

| ID | Priority | Finding and impact | Evidence |
| --- | --- | --- | --- |
| A17 | P2 | The CSV path accepts common exporter aliases and assumes time fields are already in microseconds. A schema-compatible export in seconds can therefore score with incorrect magnitudes. Require declared units or provide a versioned import profile and conformance checks. | [Unit adapter](../src/pcap_converter.py#L141) · [Source-format selection](../api.py#L345) |
| A18 | P2 | An optional learned model can abort an otherwise scoreable capture when its feature schema is incomplete. Artifact medians and some threshold properties are checked only in prediction or policy presentation. Validate required artifacts on load and represent optional signal failure separately from capture failure. | [Artifact setup](../src/hybrid_detector.py#L93) · [Model feature validation](../src/hybrid_detector.py#L227) · [Auxiliary scoring](../src/hybrid_detector.py#L334) |
| A19 | P2 | Historical diagnostics group on different timestamp parsing and filter unlabeled rows before source-minute analysis. A benign two-row comparison produced port counts of `[1, 1]` in the diagnostic and `[2, 2]` in the live path. Live grouping also uses textual addresses, so equivalent spellings can form separate groups. Publish one canonical grouping contract. | [Legacy grouping](../src/diagnose_generalized_model.py#L113) · [Live normalization](../src/traffic_features.py#L43) |
| A20 | P2 | The accuracy CLI’s “ANY of the above” metric includes different signals depending on whether the filename marks a sample. It also drops unlabeled context before running behavioral methods and can treat an unavailable binary model as a negative decision on every row. Share evaluation definitions and compute behavioral counts over all observed rows. | [CLI input filter](../check_accuracy.py#L45) · [Combined decision](../check_accuracy.py#L118) · [Availability](../src/hybrid_detector.py#L354) |
| A21 | P2 | Several historical experiments stringify null labels before evaluation or fill unknown backward counts with zero. The resulting reports can overcount attacks or treat one-way traffic as observed unanswered traffic. A PortScan experiment also chooses features using availability in held-out input. Keep legacy reports labeled as exploratory and reuse the current contracts for new comparisons. | [DDoS evaluation](../src/evaluate_heldout_ddos.py#L115) · [PortScan evaluation](../src/evaluate_heldout_portscan.py#L87) · [Zero-backward analysis](../src/evaluate_zero_backward_specialist.py#L263) |
| A22 | P2 | The independent publisher CSV merges multiple captures without a capture ID. The release measures row-level learned decisions. Independent behavioral-rule recall and uncertainty across separate networks remain open. Wilson intervals are flow-level and can be too narrow for real capture-to-capture variation. Evaluate complete, separately identified capture windows on multiple testbeds. | [Pinned data method](../benchmarks/independent-release-v1.json) · [Offline batch loop](../src/validate_release.py#L101) · [Release qualifications](../release/README.md#independent-results) |
| A23 | P3 | Historical training metadata omits an available calibration recall field, and an experimental auxiliary trainer can inherit prior metadata when writing a new artifact. Phase 5’s compressed sample is fingerprinted, while its helper uses a different output name and does not make gzip headers deterministic. Record input bytes, calibration provenance, model configuration, and immutable dataset artifacts together. | [Calibration artifact](../src/train_generalized_attack_model.py#L165) · [Auxiliary metadata](../src/retrain_aux_models.py#L132) · [Sample helper](../make_sample.py#L15) |

## Frontend and accessibility

| ID | Priority | Finding and impact | Evidence |
| --- | --- | --- | --- |
| A24 | P2 | A new analysis automatically replaces the viewed capture when complete. If an analyst is writing feedback on the previous capture, the incident view remounts and loses the unsaved note. Keep the viewed capture stable or protect drafts until the analyst switches. | [Result update](../frontend/src/useAnalysisJobs.js#L150) · [Draft state](../frontend/src/IncidentWorkspace.jsx#L116) · [Workspace key](../frontend/src/IncidentWorkspace.jsx#L322) |
| A25 | P2 | A pending evidence read has no completion deadline. The loading branch offers no retry until a failure is reported. Replay, which needs its next window, can wait indefinitely. An offline deferred-response check confirmed this state. Add a request deadline and a retry or cancel control. | [Evidence hook](../frontend/src/useEvidencePage.js#L14) · [Loading state](../frontend/src/FlowEvidence.jsx#L168) · [Replay step](../frontend/src/ReplayWorkspace.jsx#L151) |
| A26 | P2 | Server-backed pagination replaces interactive controls while the new page loads and can lose focus. In-view navigation can also remove the action that held focus. Keep paging controls mounted or restore focus to a meaningful result heading or control. | [Flow pagination](../frontend/src/FlowEvidence.jsx#L394) · [Incident pagination](../frontend/src/IncidentWorkspace.jsx#L259) · [Replay evidence](../frontend/src/ReplayWorkspace.jsx#L199) |
| A27 | P2 | The lifecycle view invalidates its loaded operator state only when the public revision increases. After a service replacement or restore, an equal or lower revision can leave the old model fingerprint displayed as current. Check availability and fingerprint as well as revision before presenting the operator state. | [Registry selection](../frontend/src/ModelLifecycleWorkspace.jsx#L249) |
| A28 | P2 | Near a strict decision boundary, score and threshold can display the same rounded value. For example, a flagged score of `0.9504` and a `0.95` threshold both render as `95.0%`. Expose sufficient precision in the inspector to explain the decision. | [Flow decision display](../frontend/src/FlowInspector.jsx#L90) |
| A29 | P2 | The default dashboard fetches Google Fonts at runtime. An otherwise local deployment has this external dependency and discloses normal browser connection metadata to the font service. Use local licensed assets or system fonts for an offline deployment. | [Font import](../frontend/src/App.css#L1) |
| A30 | P3 | ESLint checks `.js` and `.jsx`, leaving `.mjs` helpers without configured lint rules. The six feature tests exercise helper logic. The browser smoke covers Chrome and a small synthetic dataset, with room to add pagination, normal motion, additional browsers, network interruption, and operator flows. Leftover Vite scaffold assets and the template README also obscure the maintained frontend. | [Lint scope](../frontend/eslint.config.js#L7) · [Browser harness](../scripts/browser_smoke.mjs#L125) · [Frontend README](../frontend/README.md) |

## Packaging, CI, and release evidence

| ID | Priority | Finding and impact | Evidence |
| --- | --- | --- | --- |
| A31 | P2 | The deployment receipt records the caller’s verified source hash. The API response supplies model, policy, capture, and replay evidence. A running build with matching artifacts can pass without attesting its own source or image identity. Expose build provenance from the built service and compare it explicitly during verification. | [Local verification](../src/validate_release.py#L37) · [Deployment receipt](../src/validate_release.py#L142) |
| A32 | P2 | Docker sends all frontend public and source assets in its allowed subtrees, while the freeze tool permits a smaller extension and filename list. A later build input can change the delivered site without triggering drift. Generate the manifest from the real build context or build only from the manifest’s verified input set. | [Build context](../.dockerignore#L14) · [Freeze allowlist](../scripts/freeze_release.py#L39) |
| A33 | P2 | The source archive excludes the tracked compressed Phase 5 input. That is consistent with the release’s data minimization. The archived README describes the benchmark sample as bundled, so a reader with the archive alone lacks a required exact input. Distinguish archive from Git checkout and document acquisition and digest verification for the sample. | [Benchmark setup](../README.md#reproduce-the-reference-benchmark) · [Dataset manifest](../benchmarks/cicids2017-v1.json) · [Archive selection](../scripts/freeze_release.py#L20) |
| A34 | P2 | The main setup guide points to floating `requirements.txt` and later describes its scikit-learn version as pinned. Poetry advertises Python below 3.13 and substantially different dependencies. The release and containers use pinned Python 3.13 requirements. Align package metadata and all supported setup paths with the environment used for model artifacts. | [Setup](../README.md#setup) · [Compatibility claim](../README.md#L392) · [Floating dependencies](../requirements.txt) · [Poetry metadata](../pyproject.toml#L10) · [Runtime pins](../requirements-runtime.txt) |
| A35 | P3 | The load smoke checks completion and tolerates queue-limit responses. Its eight-flow inputs and bounded concurrency provide a useful regression check. They give limited latency and memory evidence for full-size captures, and the browser test does not assert the actual API origin. Add representative workloads with resource measurements and assert served origins in the deployment gate. | [Load smoke](../scripts/deployment_smoke.py#L144) · [Browser readiness](../scripts/browser_smoke.mjs#L125) · [CI checks](../.github/workflows/ci.yml#L64) |
| A36 | P3 | Git HEAD alone lacks a significant part of the working-tree implementation. The archive and model manifest preserve the tested snapshot, while the ordinary Git clone and its CI depend on intentionally recording the new source. Existing diff-check output also flags CRLF-associated whitespace in three historical scripts. Keep the release archive and a reviewed source revision aligned. | [Manifest](../release/manifest.json) · [Freeze behavior](../scripts/freeze_release.py#L186) · `git status` and `git diff --check` |

## What held up under review

- The managed path applies per-session ownership, input bounds, bounded work admission, cancellation, expiry, and reader leases. Tests exercise ownership, constrained workers, backpressure, and same-PID spool recovery. It is the strongest existing foundation for retiring the legacy routes.
- Query parameters are passed through typed filters and bound SQLite parameters. Evidence uses original flow positions, and replay groups complete available UTC minutes with stable ordering. Incident feedback and SIEM outbox paths include idempotency and transaction or retry coverage.
- Phase 5 fits medians on training data and verifies non-overlapping capture assignments. The comparison and drift references reproduce. Phase 12 verifies publisher file bytes and refuses mismatched model fingerprints, reproduces confusion counts over the full external corpus, and discloses its performance limits.
- The frontend has a native modal with focus restoration in the tested incident case, meaningful file and replay control names, mobile layouts, reduced-motion handling, and a clear ground-truth requirement for measured charts.

## Verification and remaining evidence

| Check | Outcome |
| --- | --- |
| Python suite with temporary storage and absent model directory | 174 tests and 75 subtests passed. Unit tests exercise their synthetic and mocked artifacts in this run. |
| Frontend lint, JavaScript tests, and same-origin build | Lint passed, all 6 tests passed, and Vite built 2,531 modules. All 15 source stylesheets parsed. ESLint’s `.mjs` coverage gap is listed above. |
| Source and configuration | Every repository `.py` file compiled. Workflow and Compose YAML parsed and Bash syntax passed for all 10 CI run blocks. Browser harness syntax passed. |
| Benchmark, drift, and comparison | Phase 5, the three-model benchmark, and the drift reference matched their bundled references. |
| Release archive and models | The source and six recognized local model fingerprints matched. Archive SHA-256 matched the published checksum. |
| Independent inference | The complete pinned 457,044-row corpus was rescored and matched `release/independent-evaluation.json` on the local runtime. |
| Browser and deployment | This audit used a production build, existing synthetic test coverage, offline interaction checks, and the earlier frozen native deployment receipt. A fresh live Chrome pass, a Docker build and container run, and cross-browser and representative large-capture tests remain pending. The user’s running dashboard and its sessions were left undisturbed. |

## Phase-by-phase review map

| Phase | Implementation reviewed | Evidence and most important open issue |
| --- | --- | --- |
| 1 | Hero radar, scroll pipeline, cursor, themes and reduced motion | CSS and Vite build pass. Offline font loading and standard-motion browser depth need coverage. |
| 2 | Searchable paginated evidence, available data, model provenance, native flow inspector | Evidence and linked-flow tests pass. Pagination focus and hanging reads remain open. |
| 3 | Session-scoped jobs, progress, cancellation, reload recovery | Queue tests pass. Acceptance-loss reconciliation and terminal retention capacity remain open. |
| 4 | CSV contract and recorded PCAP extraction | Parity cases pass. Link padding and ambiguous import units affect inference. |
| 5 and 5.2 | Capture-separated reference, three-model chart, per-upload scoring | Bundled references match. Release archive needs the separate Phase 5 sample and upload labels need stricter parsing. |
| 6 | Threshold conditions, eligibility, disagreements, downloadable evidence | Policy tests pass. Threshold precision and placeholder label handling affect interpretation. |
| 7 | Incident grouping, linked flows and append-only analyst feedback | Correlation and feedback tests pass. Draft replacement and later database growth remain open. |
| 8 | Stored UTC timeline and synchronized replay | Determinism tests pass. Pending reads and paging focus affect usability. |
| 9 | Read-only feed staging, deduplication, redacted SIEM export | Feed and outbox tests pass. Same-snapshot staging failure needs coverage. |
| 10 | Drift reference, candidate comparison, promotion and rollback | Lifecycle tests and drift verify pass. Registry display needs stronger identity checks. |
| 11 | Pinned same-origin deployment, CI, observability and recovery checks | Native evidence and build tests pass. Working-tree file permissions, job-spool readiness, and Docker verification are open. |
| 12 | Frozen source and model inventory, independent dataset, deployment receipt and demo | Full independent report reproduces. Generalization remains poor and build attestation is incomplete. |

## Remediation order

1. **Close the execution boundary.** Put heavy ingestion behind managed jobs, apply equivalent ownership and expiry on all active paths, and verify queue, spool, export, and database budgets with ordinary large captures.
2. **Make data and labels trustworthy.** Correct padded PCAP features, define exporter units, distinguish missing ground truth from real attack classes, and add reference fixtures that compare parsed CSV and PCAP evidence.
3. **Rebuild credible detection evidence.** Produce training and calibration manifests, measure multiple independently captured testbeds with prior operating targets, and verify recall and false alerts by capture. Preserve the current RC1 result as the baseline. Add independent behavioral-rule results with complete windows.
4. **Protect analyst work.** Recover ambiguous submissions, preserve open reviews and keyboard focus, bound read waits, and make displayed threshold decisions traceable to exact values.
5. **Complete release qualification.** Normalize packaged permissions, unify freeze and Docker inputs, inject server build identity, align installation instructions, and run the frozen archive and Docker build through browser, recovery, and representative load checks.

## Source coverage index

The index lists the exact code and runtime configuration included in the source walkthrough. The dependency lock, benchmark and release JSON, compiled archive, and binary dataset/model files have separate structural and reproducibility checks described above.

### API, model pipelines, and repository commands

| File | Lines |
| --- | ---: |
| [api.py](../api.py) | 1–1611 |
| [check_accuracy.py](../check_accuracy.py) | 1–193 |
| [make_sample.py](../make_sample.py) | 1–41 |
| [make_test_pcaps.py](../make_test_pcaps.py) | 1–133 |
| [src/analysis_jobs.py](../src/analysis_jobs.py) | 1–480 |
| [src/analyze_isolation_threshold.py](../src/analyze_isolation_threshold.py) | 1–117 |
| [src/analyze_missed_ddos.py](../src/analyze_missed_ddos.py) | 1–188 |
| [src/api.py](../src/api.py) | 1–46 |
| [src/audit_ddos_split.py](../src/audit_ddos_split.py) | 1–168 |
| [src/benchmark_captures.py](../src/benchmark_captures.py) | 1–162 |
| [src/benchmark_comparison_models.py](../src/benchmark_comparison_models.py) | 1–92 |
| [src/benchmark_dataset.py](../src/benchmark_dataset.py) | 1–164 |
| [src/capture_model_comparison.py](../src/capture_model_comparison.py) | 1–139 |
| [src/check_ddos_feature_drift.py](../src/check_ddos_feature_drift.py) | 1–278 |
| [src/check_missing_labels.py](../src/check_missing_labels.py) | 1–54 |
| [src/check_zero_backward_patterns.py](../src/check_zero_backward_patterns.py) | 1–111 |
| [src/cic_compat.py](../src/cic_compat.py) | 1–106 |
| [src/compare_benchmark_models.py](../src/compare_benchmark_models.py) | 1–156 |
| [src/compare_ddos_models.py](../src/compare_ddos_models.py) | 1–568 |
| [src/dataset_summary.py](../src/dataset_summary.py) | 1–79 |
| [src/detection_policy.py](../src/detection_policy.py) | 1–157 |
| [src/detection_policy_metrics.py](../src/detection_policy_metrics.py) | 1–114 |
| [src/diagnose_generalized_model.py](../src/diagnose_generalized_model.py) | 1–360 |
| [src/evaluate_detection_policy.py](../src/evaluate_detection_policy.py) | 1–67 |
| [src/evaluate_generalized_portscan.py](../src/evaluate_generalized_portscan.py) | 1–130 |
| [src/evaluate_heldout_ddos.py](../src/evaluate_heldout_ddos.py) | 1–490 |
| [src/evaluate_heldout_portscan.py](../src/evaluate_heldout_portscan.py) | 1–253 |
| [src/evaluate_uploaded_dataset.py](../src/evaluate_uploaded_dataset.py) | 1–562 |
| [src/evaluate_zero_backward_specialist.py](../src/evaluate_zero_backward_specialist.py) | 1–520 |
| [src/evaluation_metrics.py](../src/evaluation_metrics.py) | 1–126 |
| [src/evidence_store.py](../src/evidence_store.py) | 1–315 |
| [src/flow_contract.py](../src/flow_contract.py) | 1–119 |
| [src/flow_feed.py](../src/flow_feed.py) | 1–192 |
| [src/hybrid_detector.py](../src/hybrid_detector.py) | 1–428 |
| [src/incident_correlation.py](../src/incident_correlation.py) | 1–229 |
| [src/incident_store.py](../src/incident_store.py) | 1–169 |
| [src/inspect_dataset.py](../src/inspect_dataset.py) | 1–46 |
| [src/inspect_features.py](../src/inspect_features.py) | 1–41 |
| [src/inspect_missed_ddos.py](../src/inspect_missed_ddos.py) | 1–176 |
| [src/inspect_webattacks_raw.py](../src/inspect_webattacks_raw.py) | 1–52 |
| [src/model_lifecycle.py](../src/model_lifecycle.py) | 1–319 |
| [src/model_monitoring.py](../src/model_monitoring.py) | 1–220 |
| [src/model_provenance.py](../src/model_provenance.py) | 1–118 |
| [src/observability.py](../src/observability.py) | 1–105 |
| [src/pcap_converter.py](../src/pcap_converter.py) | 1–335 |
| [src/prepare_dataset.py](../src/prepare_dataset.py) | 1–103 |
| [src/replay_store.py](../src/replay_store.py) | 1–218 |
| [src/retrain_aux_models.py](../src/retrain_aux_models.py) | 1–149 |
| [src/siem_export.py](../src/siem_export.py) | 1–204 |
| [src/test_saved_model.py](../src/test_saved_model.py) | 1–37 |
| [src/traffic_features.py](../src/traffic_features.py) | 1–243 |
| [src/train_generalized_attack_model.py](../src/train_generalized_attack_model.py) | 1–211 |
| [src/train_isolation_forest.py](../src/train_isolation_forest.py) | 1–201 |
| [src/train_random_forest.py](../src/train_random_forest.py) | 1–180 |
| [src/train_rf_v3.py](../src/train_rf_v3.py) | 1–152 |
| [src/train_rf_with_pcap.py](../src/train_rf_with_pcap.py) | 1–150 |
| [src/validate_release.py](../src/validate_release.py) | 1–228 |

### Frontend and client tests

| File | Lines |
| --- | ---: |
| [frontend/.gitignore](../frontend/.gitignore) | 1–24 |
| [frontend/eslint.config.js](../frontend/eslint.config.js) | 1–21 |
| [frontend/index.html](../frontend/index.html) | 1–15 |
| [frontend/package.json](../frontend/package.json) | 1–30 |
| [frontend/src/App.css](../frontend/src/App.css) | 1–1659 |
| [frontend/src/App.jsx](../frontend/src/App.jsx) | 1–859 |
| [frontend/src/CaptureModelComparison.css](../frontend/src/CaptureModelComparison.css) | 1–175 |
| [frontend/src/CaptureModelComparison.jsx](../frontend/src/CaptureModelComparison.jsx) | 1–114 |
| [frontend/src/CaptureOverview.jsx](../frontend/src/CaptureOverview.jsx) | 1–213 |
| [frontend/src/DetectionPolicy.css](../frontend/src/DetectionPolicy.css) | 1–113 |
| [frontend/src/DetectionPolicy.jsx](../frontend/src/DetectionPolicy.jsx) | 1–191 |
| [frontend/src/EvaluationRun.css](../frontend/src/EvaluationRun.css) | 1–171 |
| [frontend/src/EvaluationRun.jsx](../frontend/src/EvaluationRun.jsx) | 1–202 |
| [frontend/src/EvidenceWorkspace.css](../frontend/src/EvidenceWorkspace.css) | 1–196 |
| [frontend/src/FlowEvidence.jsx](../frontend/src/FlowEvidence.jsx) | 1–422 |
| [frontend/src/FlowInspector.jsx](../frontend/src/FlowInspector.jsx) | 1–113 |
| [frontend/src/IncidentWorkspace.css](../frontend/src/IncidentWorkspace.css) | 1–168 |
| [frontend/src/IncidentWorkspace.jsx](../frontend/src/IncidentWorkspace.jsx) | 1–333 |
| [frontend/src/IntegrationsWorkspace.css](../frontend/src/IntegrationsWorkspace.css) | 1–81 |
| [frontend/src/IntegrationsWorkspace.jsx](../frontend/src/IntegrationsWorkspace.jsx) | 1–208 |
| [frontend/src/JobProgress.css](../frontend/src/JobProgress.css) | 1–88 |
| [frontend/src/JobProgress.jsx](../frontend/src/JobProgress.jsx) | 1–77 |
| [frontend/src/ModelBenchmark.css](../frontend/src/ModelBenchmark.css) | 1–186 |
| [frontend/src/ModelBenchmark.jsx](../frontend/src/ModelBenchmark.jsx) | 1–160 |
| [frontend/src/ModelLifecycleWorkspace.css](../frontend/src/ModelLifecycleWorkspace.css) | 1–135 |
| [frontend/src/ModelLifecycleWorkspace.jsx](../frontend/src/ModelLifecycleWorkspace.jsx) | 1–355 |
| [frontend/src/NetworkRadar.jsx](../frontend/src/NetworkRadar.jsx) | 1–271 |
| [frontend/src/PipelineCanvas.jsx](../frontend/src/PipelineCanvas.jsx) | 1–235 |
| [frontend/src/PipelineStory.css](../frontend/src/PipelineStory.css) | 1–416 |
| [frontend/src/PipelineStory.jsx](../frontend/src/PipelineStory.jsx) | 1–195 |
| [frontend/src/ReplayWorkspace.css](../frontend/src/ReplayWorkspace.css) | 1–138 |
| [frontend/src/ReplayWorkspace.jsx](../frontend/src/ReplayWorkspace.jsx) | 1–217 |
| [frontend/src/SignalCursor.css](../frontend/src/SignalCursor.css) | 1–99 |
| [frontend/src/SignalCursor.jsx](../frontend/src/SignalCursor.jsx) | 1–207 |
| [frontend/src/SignalMotion.css](../frontend/src/SignalMotion.css) | 1–206 |
| [frontend/src/ThroughputChart.jsx](../frontend/src/ThroughputChart.jsx) | 1–39 |
| [frontend/src/detection.mjs](../frontend/src/detection.mjs) | 1–60 |
| [frontend/src/detection.test.mjs](../frontend/src/detection.test.mjs) | 1–41 |
| [frontend/src/evidence-utils.mjs](../frontend/src/evidence-utils.mjs) | 1–27 |
| [frontend/src/evidence-utils.test.mjs](../frontend/src/evidence-utils.test.mjs) | 1–25 |
| [frontend/src/index.css](../frontend/src/index.css) | 1–17 |
| [frontend/src/main.jsx](../frontend/src/main.jsx) | 1–10 |
| [frontend/src/useAnalysisJobs.js](../frontend/src/useAnalysisJobs.js) | 1–365 |
| [frontend/src/useEvidencePage.js](../frontend/src/useEvidencePage.js) | 1–44 |
| [frontend/src/useSignalLighting.js](../frontend/src/useSignalLighting.js) | 1–68 |
| [frontend/vite.config.js](../frontend/vite.config.js) | 1–7 |

### Python regression tests

| File | Lines |
| --- | ---: |
| [tests/test_api.py](../tests/test_api.py) | 1–291 |
| [tests/test_benchmark_captures.py](../tests/test_benchmark_captures.py) | 1–62 |
| [tests/test_benchmark_dataset.py](../tests/test_benchmark_dataset.py) | 1–121 |
| [tests/test_check_accuracy.py](../tests/test_check_accuracy.py) | 1–32 |
| [tests/test_cic_compat.py](../tests/test_cic_compat.py) | 1–52 |
| [tests/test_compare_benchmark_models.py](../tests/test_compare_benchmark_models.py) | 1–59 |
| [tests/test_deployment_api.py](../tests/test_deployment_api.py) | 1–48 |
| [tests/test_detection_policy.py](../tests/test_detection_policy.py) | 1–97 |
| [tests/test_detection_policy_metrics.py](../tests/test_detection_policy_metrics.py) | 1–114 |
| [tests/test_diagnose_generalized_model.py](../tests/test_diagnose_generalized_model.py) | 1–25 |
| [tests/test_evaluate_uploaded_dataset.py](../tests/test_evaluate_uploaded_dataset.py) | 1–23 |
| [tests/test_evaluation_metrics.py](../tests/test_evaluation_metrics.py) | 1–104 |
| [tests/test_evidence_api.py](../tests/test_evidence_api.py) | 1–296 |
| [tests/test_extractor_contract.py](../tests/test_extractor_contract.py) | 1–151 |
| [tests/test_flow_contract.py](../tests/test_flow_contract.py) | 1–41 |
| [tests/test_flow_feed.py](../tests/test_flow_feed.py) | 1–151 |
| [tests/test_freeze_release.py](../tests/test_freeze_release.py) | 1–129 |
| [tests/test_hybrid_detector.py](../tests/test_hybrid_detector.py) | 1–257 |
| [tests/test_incident_correlation.py](../tests/test_incident_correlation.py) | 1–129 |
| [tests/test_incident_store.py](../tests/test_incident_store.py) | 1–131 |
| [tests/test_integrations_api.py](../tests/test_integrations_api.py) | 1–165 |
| [tests/test_jobs_api.py](../tests/test_jobs_api.py) | 1–361 |
| [tests/test_model_lifecycle.py](../tests/test_model_lifecycle.py) | 1–175 |
| [tests/test_model_lifecycle_api.py](../tests/test_model_lifecycle_api.py) | 1–126 |
| [tests/test_model_monitoring.py](../tests/test_model_monitoring.py) | 1–109 |
| [tests/test_model_provenance.py](../tests/test_model_provenance.py) | 1–75 |
| [tests/test_observability.py](../tests/test_observability.py) | 1–191 |
| [tests/test_pcap_converter.py](../tests/test_pcap_converter.py) | 1–47 |
| [tests/test_replay_api.py](../tests/test_replay_api.py) | 1–226 |
| [tests/test_replay_store.py](../tests/test_replay_store.py) | 1–150 |
| [tests/test_siem_export.py](../tests/test_siem_export.py) | 1–158 |
| [tests/test_target_flood.py](../tests/test_target_flood.py) | 1–89 |

### Build, deployment, and release commands

| File | Lines |
| --- | ---: |
| [.dockerignore](../.dockerignore) | 1–21 |
| [.github/workflows/ci.yml](../.github/workflows/ci.yml) | 1–87 |
| [.gitignore](../.gitignore) | 1–27 |
| [.streamlit/config.toml](../.streamlit/config.toml) | 1–2 |
| [Dockerfile](../Dockerfile) | 1–37 |
| [compose.yaml](../compose.yaml) | 1–23 |
| [pyproject.toml](../pyproject.toml) | 1–32 |
| [requirements-benchmark.txt](../requirements-benchmark.txt) | 1–11 |
| [requirements-ci.txt](../requirements-ci.txt) | 1–9 |
| [requirements-dev.txt](../requirements-dev.txt) | 1–2 |
| [requirements-pcap.txt](../requirements-pcap.txt) | 1–3 |
| [requirements-runtime.txt](../requirements-runtime.txt) | 1–27 |
| [requirements.txt](../requirements.txt) | 1–11 |
| [scripts/browser_smoke.mjs](../scripts/browser_smoke.mjs) | 1–338 |
| [scripts/deployment_smoke.py](../scripts/deployment_smoke.py) | 1–219 |
| [scripts/freeze_release.py](../scripts/freeze_release.py) | 1–380 |

The root README, operator guide, historical audit and aggregate experiment reports were reviewed for assumptions and claims. The source archive, lockfile, and published benchmark and release JSON were checked as machine-readable artifacts. The fixture generator received a static review with its packet writes left unexecuted.
