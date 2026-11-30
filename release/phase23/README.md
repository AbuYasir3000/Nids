# NetraIDS Phase 23 research snapshot v1

This snapshot freezes the study through Phase 22 and records the reproduced Phase 16–19 results. It packages the existing primary detector and the Boosted Trees research shadow for the demo. Phase 18 selected zero nominees and the independent TRUST Lab population remains unqualified. The results describe the registered calibration and development recordings. [Study results](../../docs/phase19-evaluation.md) · [Historical RC1](../README.md)

## Release files

| File | Purpose |
| --- | --- |
| `netraids-phase23-v1-source.tar.gz` | Source, frozen benchmark receipts, dependency locks, paper sources and figure generator, and the embedded Phase 23 manifest. |
| `manifest.json` | File hashes for the source tree, deployed and research model files, corpus splits, and scope of the study. |
| `reproduction-receipt.json` | Full rerun of the corpus, candidate fits, calibration, and development and scaling evaluation. |
| `deployment-receipt.json` | Exact source, settings, asset and model fingerprints observed in the isolated Intel macOS runtime under Rosetta. |
| `manuscript.pdf` | Venue-neutral working paper for author review. |
| `SHA256SUMS` | Byte fingerprints for the accompanying release files and separate local model archive. |

The trusted model archive is generated locally at `data/processed/netraids-phase23-release-v1/netraids-phase23-v1-models.tar.gz`. Treat fitted model files as trusted local inputs and verify their hashes before loading them. The source archive contains no raw or per-flow datasets. The original RC1 manifest, archive, and aggregate evaluation keep their historical paths in this source package. [Data provenance](../../docs/dataset-inventory.md) · [Paper and venue review](../../research/venue-check.md)

## Verify and run the demo

Verify both archive hashes against `SHA256SUMS` before extracting into a fresh directory. Extract the source and the trusted model archive into the same directory. Use a clean Python 3.13 environment with `requirements-runtime.txt` and install the frontend with its lockfile. Run from the extracted root.

```bash
python -m scripts.phase23_release verify --manifest release/phase23/manifest.json
VITE_API_URL='' npm --prefix frontend ci --no-audit --no-fund
VITE_API_URL='' npm --prefix frontend run build
export NETRA_FRONTEND_DIR="$PWD/frontend/dist"
export NETRA_SERVING_BUNDLE_DIR="$PWD/data/processed/netraids-serving-v1"
export NETRA_RESULTS_DIR="$(mktemp -d)"
export NETRA_SERVING_STATE="$NETRA_RESULTS_DIR/serving-v1.json"
export NETRA_INTEGRATION_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m uvicorn api:app --host 127.0.0.1 --port 18023 --workers 1
```

Open the app at `http://127.0.0.1:18023`. Upload your PCAP or generate the exact labeled demo from the publisher CSV with `python scripts/make_phase23_demo.py --source <input-csv> --destination <new-directory>`. In **Evaluation**, open the frozen development benchmark and current capture to compare counts, recall, false-alert rates, and model hashes. In **Replay**, return to the same minute to inspect its evidence. The 4,096-flow labeled demo verifies this workflow and its artifact identities. [Phase 21 comparison](../../docs/model-comparison.md) · [Phase 22 Chrome checks](../../docs/frontend-motion.md)

For browser checks with timestamps and incidents that are deterministic across runs, use `python scripts/deployment_smoke.py fixture <new-directory> --browser-benchmark` and launch a separate fixture deployment with those synthetic models. Run `node scripts/browser_smoke.mjs --url <app-url> --capture <fixture-directory>/capture.csv --phase22`. The native Intel deployment verifier is `scripts/verify_phase23_deployment.py`. It expects a clean Rosetta runtime on Apple silicon, the frozen archive, its extracted source and build, a generated labeled fixture, and the isolated operator token environment variable.

## Reproduce the study

Use the pinned Darwin arm64 research runtime and the publisher files listed in the Phase 16 manifest. Rebuild the three splits from raw inputs. Train the seven candidates using only the train and calibration splits. Reproduce the Phase 18 `--verify` selection, then prepare the two scaling arms and run the Phase 19 `--verify` development evaluation. Use fresh output directories. The study receipt records exact module invocations and the measurements that vary by run. [Corpus build](../../docs/training-corpus.md) · [Candidate fit](../../docs/model-candidates.md) · [Calibration verification](../../docs/evaluation-protocol.md#reproduce-calibration) · [Scaling verification](../../docs/phase19-evaluation.md#reproduce)

To verify already reconstructed splits, restore them under `data/processed/netraids-corpus-v1` and add `--with-corpus` to `scripts.phase23_release verify`. To rebuild the source and local model archives from a matching checkout, run `python -m scripts.phase23_release freeze --destination <new-directory>` with the full verified data and model files in place.

Check the paper's generated exhibits with `python research/render_rc1_results.py --check` and `python research/render_phase23_results.py --check`. Compile `research/manuscript.tex` with a LaTeX toolchain from the research directory. The paper and venue review are prepared for the responsible authors to review and approve.
