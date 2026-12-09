# ArgusIDS operator guide

The Compose deployment serves the dashboard and analysis API from one address. Use the synthetic demo to check installation and practice the workflow. Use the frozen release with trusted model artifacts when you need results tied to a specific version and evaluation.

## Run the synthetic demo

Run these commands from the repository root with Docker running. The demo check uses Docker Compose v2, Python 3.13, Node.js 22, and Chrome. On macOS, keep the repository in a directory Docker Desktop can share.

```bash
mkdir -p data/processed
argus_demo_dir="$(mktemp -d "$PWD/data/processed/argus-demo-XXXXXX")"
argus_demo_project="$(basename "$argus_demo_dir" | tr '[:upper:]' '[:lower:]')"
python3.13 -m venv "$argus_demo_dir/venv"
argus_demo_python="$argus_demo_dir/venv/bin/python"
"$argus_demo_python" -m pip install --only-binary=:all: -r requirements-benchmark.txt
"$argus_demo_python" scripts/deployment_smoke.py fixture "$argus_demo_dir/fixture"
chmod a+rx "$argus_demo_dir/fixture/models"
chmod a+r "$argus_demo_dir/fixture/models/"*.joblib

export ARGUS_MODELS_DIR="$argus_demo_dir/fixture/models"
export ARGUS_PORT=18000
argus_demo_url="http://127.0.0.1:$ARGUS_PORT"
docker compose -p "$argus_demo_project" up --build --wait --wait-timeout 90
printf 'Dashboard: %s\nCapture: %s\n' "$argus_demo_url" "$argus_demo_dir/fixture/capture.csv"
```

The generated Random Forest and Isolation Forest use a small synthetic training set and two features. The fixture contains eight labeled flows in three UTC minutes. The optional binary classifier and per-capture three-model comparison bundle require their own artifacts. The independent evaluation uses the frozen release artifacts and separately sourced captures. [Independent release validation](../README.md#independent-release-validation), [release evidence](../release/README.md).

Open the dashboard and use the generated CSV to check the workflow.

1. In **Captures**, confirm **Detector ready**, select `capture.csv`, and choose **Run analysis**. The findings show eight analyzed flows and let you export the scored CSV.
2. Choose **Review incidents**. Select a result in the **Review queue** and check **Why these flows were grouped**. Open **Inspect** beside a linked flow to see its original row number, endpoints, observed fields, and detector signals. Press Escape to return to the linked row. On a private analysis, choose a **Review outcome** and save it to check the review history.
3. In **Replay**, use the slider or previous and next controls. The fixture visits 12:00, 12:01, and 12:04 UTC on January 1, 2025. **Play** steps through recorded minutes and skips the gap. Return to an earlier minute and check that flow identifiers and counts match your first visit.
4. In **Evaluation**, open **Detection policy** and compare the displayed thresholds, coverage, and detector measurements. Use **Download evaluation JSON** to retain the capture and policy fingerprints with the results.
5. In **Integrations**, choose **Download redacted NDJSON**. Each line summarizes an incident and its signals. The download uses your private analysis session and works on the default Compose deployment.

Run the automated checks in the same terminal. The browser smoke uses a fresh Chrome profile. Set `CHROME_BIN` if your browser executable is outside the locations the script searches.

```bash
node scripts/browser_smoke.mjs --url "$argus_demo_url" \
  --capture "$argus_demo_dir/fixture/capture.csv"
"$argus_demo_python" scripts/deployment_smoke.py load --url "$argus_demo_url" \
  --capture "$argus_demo_dir/fixture/capture.csv" --session-file "$argus_demo_dir/session.json"
docker compose -p "$argus_demo_project" restart app
"$argus_demo_python" scripts/deployment_smoke.py recover --url "$argus_demo_url" \
  --capture "$argus_demo_dir/fixture/capture.csv" --session-file "$argus_demo_dir/session.json"
```

Chrome checks the real upload, accessible control names, keyboard focus, linked evidence, replay, reduced motion, and the compact layout. The load check reports submitted, completed, and backpressured jobs. HTTP 429 is expected when the queue reaches capacity. Recovery checks that the prior private session is rejected and a fresh upload can reach replay. For another load and recovery check, choose a fresh session-file path. Treat that file as private while the deployment that issued it is running.

Stop the demo with `docker compose -p "$argus_demo_project" down`. The generated fixture remains in its local directory.

## Start a frozen release

Use the source bundle that accompanies the release manifest. Obtain the matching trusted model artifacts through your approved distribution channel. Joblib artifacts are executable when loaded. The project keeps trained models and capture datasets out of Git.

Stage the approved bundle in a fresh directory. Compose mounts it read-only at `/app/models`. Supply the Random Forest and `isolation_forest.joblib` identified by the manifest, along with any optional artifacts it lists. The copy sets read access for the non-root container account.

```bash
argus_trusted_models="/absolute/path/to/approved-models"
argus_release_manifest="/absolute/path/to/release-manifest.json"
mkdir -p "$PWD/models"
export ARGUS_MODELS_DIR="$(mktemp -d "$PWD/models/argus-release-XXXXXX")"
chmod a+rx "$ARGUS_MODELS_DIR"
for artifact in "$argus_trusted_models/"*.joblib; do
  install -m 0644 "$artifact" "$ARGUS_MODELS_DIR/"
done
argus_release_project="$(basename "$ARGUS_MODELS_DIR" | tr '[:upper:]' '[:lower:]')"
export ARGUS_PORT=8000

python3.13 scripts/freeze_release.py verify --manifest "$argus_release_manifest" \
  --models-dir "$ARGUS_MODELS_DIR" &&
  docker compose -p "$argus_release_project" up --build --wait --wait-timeout 90 &&
  curl -fsS "http://127.0.0.1:$ARGUS_PORT/readyz"
```

The fresh Compose project starts with an empty lifecycle registry. If you operate an existing deployment, preserve its registry and check the selected artifact in **Model lifecycle** before analyzing the release verification capture. Compare the artifact fingerprints and policy shown in the capture’s evaluation JSON with the release evidence. An artifact change or promotion calls for a new release record when you want the updated deployment to have its own independent validation.

## Analyze an authorized capture

- Use a CIC-compatible CSV that satisfies the mounted model’s feature schema. The historical CIC-trained models expect 80 features. For recorded packets, upload a `.pcap`, `.pcapng`, or `.pcap10` file. The container includes the offline converter. Dashboard uploads allow up to 64 MiB and 100,000 flows. The converter has a three-minute limit and a 128 MiB converted-data limit.
- Include timestamps, endpoints, and packet counts when available. Explicit offsets are converted to UTC, and timestamps without offsets are interpreted as UTC. Flows without a usable timestamp remain visible in **Flow evidence** and are counted separately in **Replay**. Missing inputs reduce the coverage of rules that use them.
- In **Flow evidence**, search by endpoint, port, flow identifier, or classification. The behavioral timeline links events to their contributing rows. An incident’s grouping reasons show the evidence that connected its members. Keep in mind that a detector flag calls for review and a saved review records the analyst’s decision.
- In **Evaluation**, use the labeled eligible-flow counts alongside attack recall, benign false-alert rates, and the 95% Wilson intervals. The intervals describe uncertainty within the supplied sample. Model disagreements can be inspected on their contributing flows. If the fitted comparison bundle is installed, **Compare three models** shows accuracy on labeled flows and prediction distributions on unlabeled flows. PCAP files supply packet observations and need independent labels for measured accuracy.
- Export before the analysis expires. **Export CSV** contains flow-level findings. **Download evaluation JSON** includes capture and policy provenance. **Download redacted NDJSON** omits endpoints, individual flows, and review notes while retaining incident types, counts, stable event IDs, and UTC minute when available. Apply your organization’s sharing rules to each export.

The application runs one analysis at a time, with up to five active jobs across the API and two per browser session. You can browse while a job is queued or running. **Cancel analysis** stops a queued job immediately. A running detector can finish its current step before cancellation takes effect.

## Enable operator controls, feeds, and an outbox

The default Compose deployment supports manual uploads and downloadable findings. For authorized feed import, SIEM outbox publication, or model lifecycle changes, configure an operator token. Keep credential setup and the dashboard on a trusted local deployment.

Create a host directory for finalized flow CSVs and generate a token in the terminal you use to start Compose.

```bash
export ARGUS_OPERATOR_FEED="$PWD/data/processed/operator-feed"
install -d -m 0755 "$ARGUS_OPERATOR_FEED"
export ARGUS_INTEGRATION_TOKEN="$(python3.13 -c 'import secrets; print(secrets.token_urlsafe(32))')"
# On macOS, copy the token for the dashboard’s Operator token field.
printf '%s' "$ARGUS_INTEGRATION_TOKEN" | pbcopy
```

Save this override as `data/processed/compose.operator.yaml`. It adds a read-only feed mount and puts the outbox on the existing persistent data volume. [Compose file merge rules](https://docs.docker.com/reference/compose-file/merge/).

```yaml
services:
  app:
    environment:
      ARGUS_INTEGRATION_TOKEN: ${ARGUS_INTEGRATION_TOKEN:?Set the operator token}
      ARGUS_FLOW_FEED_DIR: /app/feed
      ARGUS_SIEM_OUTBOX_DIR: /var/lib/argus/siem-outbox
    volumes:
      - type: bind
        source: ${ARGUS_OPERATOR_FEED:?Set the operator feed path}
        target: /app/feed
        read_only: true
        bind:
          create_host_path: false
```

Applying the configuration can recreate the API process and expire active capture sessions. Export required results first. Use the same release project, models directory, and port as the deployment you are updating.

```bash
argus_operator_override="data/processed/compose.operator.yaml"
docker compose -p "$argus_release_project" -f compose.yaml -f "$argus_operator_override" up -d --wait
docker compose -p "$argus_release_project" -f compose.yaml -f "$argus_operator_override" \
  exec app mkdir -p /var/lib/argus/siem-outbox
```

- **Import snapshots.** Write a finished CIC-compatible CSV to the feed by renaming it into the directory and make it readable to the container account. Enter the token in **Integrations**, select **Load snapshots**, then choose **Import**. The current session reuses a completed analysis for a byte-identical snapshot.
- **Publish findings.** On a completed private analysis, select **Publish to SIEM outbox** with the token. A local collector with read access can ingest the finished `argus-*.ndjson` files and deduplicate using `event_id`. Keep files in the outbox according to your retention policy so repeat publishes can return the existing receipt.
- **Review model changes.** In **Model lifecycle**, inspect the active artifact, revision, and capture monitoring. Supply the token to **Load operator controls**, select an installed Random Forest candidate, and enter a reason to **Save shadow selection**. Analyze a fresh capture to compare the models on the same flows. The active model still supplies findings. Promote or roll back with a recorded reason after your review, then confirm the revision and artifact fingerprint. A completed capture retains the model revision it used during analysis.

## Check health and recover

```bash
argus_url="http://127.0.0.1:${ARGUS_PORT:-8000}"
curl -sS -i "$argus_url/livez"
curl -sS -i "$argus_url/readyz"
curl -fsS "$argus_url/metrics"
docker compose -p "$argus_release_project" logs --tail 100 app
```

| Symptom | Check |
| --- | --- |
| The dashboard is unreachable | Check Docker status, the bound port, and `/livez`. Use the host address from the Compose port binding. |
| The app responds but `/readyz` returns HTTP 503 | Read the named readiness checks. Verify model files and permissions, the persistent results directory, and the built dashboard. Use `/health` for model load details. |
| Upload is rejected | Check file type, required features, size, row count, and PCAP conversion limits. On HTTP 429, wait for an active job to finish or cancel your queued job before retrying. |
| Model comparison or a policy signal is unavailable | Check optional model artifacts and the capture’s label or feature coverage. A readiness pass covers the required detector and job infrastructure. |
| Feed or publish action is unavailable | Check the token and the configured mounts. Confirm the feed is readable and the outbox exists and is writable by the API account. |
| Capture or review history disappeared | Reanalyze the original capture after the one-hour result expiry or an API restart. Use previously downloaded exports for retained evidence. |

Match the response’s `X-Request-ID` to the structured request record in the service logs. Metrics show request durations, queue capacity, and job outcomes. Those metrics reset when the API process restarts. Refreshing a browser tab can reconnect to its current private analysis while that process is running.

`docker compose down` stops the service and retains named volumes. In Compose, the model lifecycle registry and configuration’s SIEM outbox live on the `argus-data` volume. Preserve that volume for recovery and handle capture and export retention separately. The Compose port is bound to loopback for local use.
