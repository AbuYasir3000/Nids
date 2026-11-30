# NetraIDS shared flow contract

Phase 15 defines `netraids-shared-cic-flow-v1` for the multi-source training study. The initial adapters cover the original CIC-IDS2017 full-flow CSVs and the publisher’s processed CSE-CIC-IDS2018 CSVs. They emit the same ordered feature columns and record the original source and recording day for every eligible row. The dashboard's historical 80-feature artifacts use their existing, separately versioned extraction and inference contract. [Machine-readable contract](../benchmarks/shared-flow-contract-v1.json) · [Selected sources](dataset-inventory.md)

## Features and units

| Output | Unit | Definition |
| --- | --- | --- |
| `flow_duration_us` | Microseconds | Elapsed time from first to last observed packet. Both supported Java-export variants declare microseconds. |
| `forward_packets`, `backward_packets` | Packets | Observed counts in the exporter’s forward and reverse flow directions. |
| `forward_payload_bytes`, `backward_payload_bytes` | Bytes | TCP or UDP transport payload totals per direction. A packet can carry zero payload. |
| `packets_per_second` | Packets per second | Directional packet sum divided by positive duration in seconds. |
| `payload_bytes_per_second` | Bytes per second | Directional payload sum divided by positive duration in seconds. |

The adapter recomputes rates from the shared quantities. A valid zero-duration row has missing rate values. Measured zeros remain zero. Quantities must be finite, nonnegative whole numbers. The adapter excludes a row if neither direction has a packet or a direction reports payload with zero packets. TCP and UDP are the qualified transport types. Rows with observed IPv6 endpoints are excluded because historical exporter paths use different time units. If a CSV omits endpoints, address-family verification is unavailable and the report records that coverage gap. [CICFlowMeter packet reader](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/PacketReader.java) · [CICFlowMeter flow definitions](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java)

Only the seven ordered entries in `FEATURE_COLUMNS` enter the shared matrix. Ports, endpoints, protocol, absolute time, file names, capture groups, and labels stay outside the fit matrix. Protocol qualifies eligibility. Pooled length statistics, IAT, flag, bulk, and direction-ratio features need further exporter parity evidence. Differences in flow construction, sampling, and direction assignment can affect even physically comparable quantities. The included fixture checks normalization of equivalent observations. It cannot establish physical equality for unrelated traffic or every historical exporter version. [Historical exporter and label audit](https://intrusion-detection.distrinet-research.be/CNS2022/) · [Parity tests](../tests/test_training_flow_contract.py)

## Labels, timestamps, and capture provenance

- The exact original source variants have allowlisted labels. For example, `FTP-Patator` and `FTP-BruteForce` both map to `FTP Brute Force`, and `Infilteration` maps to `Infiltration`. Source-specific DDoS subtypes retain their class names. Missing labels, known placeholders, and unrecognized labels are excluded with distinct reasons. An eligible flow has binary target `0` for `BENIGN` or `1` for a mapped attack class.
- The CSV output retains the dataset ID, publisher file name as `capture_id`, recording day as `capture_group`, one-based CSV body record ordinal, and raw and canonical labels. The JSON report binds the data to the source SHA-256 and contract SHA-256. Multiple official files from the same recording day share one group.
- Original offset-free timestamps are parsed day-first or year-first and stored as local wall time. Explicit offsets are normalized to UTC. Missing or invalid timestamps stay unavailable and are counted. Mismatches between the local date and published recording day are reported. The capture group comes from documented file provenance. Timestamp fields serve provenance and coverage. [CICFlowMeter date formatter](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/DateFormatter.java)
- Exclusions are mutually exclusive and counted by reason and raw label. Repeated headers and wrong-width records are identified before feature parsing. A structurally ambiguous file header or unparseable CSV quoting stops qualification, allowing the source to be checked before use. Numeric and label interpolation, feature fitting, deduplication, and split assignment belong to later phases.

## Run a source audit

Run this from the repository root in the pinned Python environment. The default command returns a JSON qualification report. `--output-csv` optionally writes eligible rows to a new file. Keep generated normalized CSVs in the ignored `data/processed/` directory alongside their reports. [Publisher object acquisition](dataset-inventory.md#verify-the-inventory-and-acquire-files)

```bash
python3.13 -m src.training_flow_contract \
  --source cic-ids2017-generated-flows \
  --input 'data/raw/Wednesday-workingHours.pcap_ISCX.csv'

python3.13 -m src.training_flow_contract \
  --source cse-cic-ids2018-aws-flow-csv \
  --input 'data/raw/cse-cic-ids2018/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv' \
  --output-csv 'data/processed/cse-cic-ids2018-2018-03-01.shared-v1.csv'
```

### Qualification evidence

The reference report contains the full scans of the eight local CIC-IDS2017 files and the 107,842,858-byte CSE-CIC-IDS2018 March 1 object. Counts are structural eligibility before deduplication and split assignment. The remaining 2018 files and other inventory candidates require source-specific qualification before inclusion. [Measured qualification reports](../benchmarks/shared-flow-contract-v1.reference.json)

| Source | Input rows | Eligible | Exclusions |
| --- | ---: | ---: | --- |
| CIC-IDS2017, eight CSVs | 3,119,345 | 2,828,932 | 288,602 blank ground-truth labels, 1,696 unsupported protocols, and 115 invalid feature rows |
| CSE-CIC-IDS2018, March 1 | 331,125 | 323,951 | 25 repeated headers and 7,149 unsupported protocols |

All eligible timestamps in these inputs were offset-free. The March 1 export lacks both endpoint columns. Preserve these coverage differences when specifying evaluation eligibility.
