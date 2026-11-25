# NetraIDS 2.2.0 release candidate 1

This package freezes the source, runtime inputs, and model fingerprints tested on November 24, 2026. The extracted source verified against the manifest, rebuilt the dashboard from the lockfile, and reproduced the complete independent evaluation.

| Release artifact | Contents |
| --- | --- |
| [Source snapshot](netraids-2.2.0-rc1-source.tar.gz) | Frozen source, dependency pins, operator guide, and manifest |
| [Release manifest](manifest.json) | SHA-256 and byte size of source files and trusted model artifacts, plus Docker base image pins |
| [Independent evaluation](independent-evaluation.json) | Exact model and corpus fingerprints, saved thresholds, confusion counts, scores, and 95% Wilson intervals |
| [Deployment receipt](deployment-receipt.json) | Observed model and policy fingerprints, lifecycle revision, and replay coverage from the running API |
| [Operator guide and demo](../docs/operator-guide.md) | Reproducible setup, analysis, review, replay, export, and restart workflows |

The source tree SHA-256 is `be5fd18764aa2658bc9565f578895cba16f99512d25dea71d8850f86b571e5ee`. The source archive SHA-256 is `6d4712db57bf71d45ce5bc2c9c9f6902c7af7e1c1bd62b395e05858c480acae8`. Use the original manifest with the archive and obtain the matching trusted `.joblib` artifacts separately.

## Independent results

The publisher’s external ASEADOS-SDN-IoT CSV contains 457,044 flows from a separate testbed, including 196,247 labeled attacks and 260,797 benign flows. Every flow was scored using the release artifacts and saved thresholds. The release test used the publisher’s labels as binary attack-vs-benign ground truth. [University College Dublin data notes](https://aseados.ucd-cs.ie/datasets/SDN-IoT/README.txt) · [Yasarathna and Le-Khac, ASEADOS-SDN-IoT](https://doi.org/10.1016/j.iot.2026.101891) · [Input fingerprint and method](../benchmarks/independent-release-v1.json)

| Signal | Accuracy | Attack recall | Benign false-alert rate |
| --- | ---: | ---: | ---: |
| Deployed Random Forest v3 | 57.061% | 0.000% | 0.001% |
| Deployed binary classifier | 57.062% | 0.000% | 0.000% |
| Deployed Isolation Forest | 56.368% | 17.450% | 14.346% |
| Comparison Random Forest | 57.258% | 0.466% | 0.006% |
| Comparison Linear Regression | 57.246% | 7.291% | 5.164% |
| Comparison Deep Learning | 48.929% | 0.524% | 14.646% |

An always-benign baseline scores 57.062% accuracy on this corpus. The deployed Random Forest and binary classifier flagged zero attacks. Isolation Forest flagged 34,246 attacks and 37,415 benign flows. These results support keeping the package at release-candidate status for detection performance on external traffic.

The test covers one independent testbed. The CSV merges capture sessions without a capture identifier, so behavioral-rule recall and false-alert rates remain unmeasured. The Wilson intervals describe flow-level sampling uncertainty and do not account for dependence between correlated flows or variation across deployments. Training and calibration records point to other captures. Some legacy artifacts lack complete training-file hashes and split records. The supplied fingerprints verify the model bytes evaluated.

## Deployment exercised

The extracted snapshot ran on Apple silicon macOS using CPython 3.13.3, Uvicorn 0.54.0, the exact Python runtime pins, and a clean frontend build under Node 22.15.1. The single-origin endpoint served the production HTML, JavaScript, and CSS with matching byte hashes. Through the managed upload API, the first 4,096 rows of the pinned CSV produced 4 replay windows. The API returned the expected model, comparison-bundle, and policy fingerprints and reproduced the first window on repeated requests. The Docker and CI configuration is frozen in the source. Docker verification remains pending.

To reproduce the offline evaluation, follow the commands in the project README. To verify a running native deployment, use the same manifest and evaluation report with the managed API check. The API receipt records the actual analysis runtime and model selections.

```bash
python3.13 -m src.validate_release deployment --url http://127.0.0.1:8000 \
  --manifest release/manifest.json --evaluation release/independent-evaluation.json \
  --capture /absolute/path/to/ASEADOS_SDN_IoT.csv
```

[Independent validation commands](../README.md#independent-release-validation)
