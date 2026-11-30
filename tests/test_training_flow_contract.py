import csv
import io
from datetime import datetime, timezone

import pytest

from src.training_flow_contract import FEATURE_COLUMNS, analyze_source


SOURCE_2017 = "cic-ids2017-generated-flows"
SOURCE_2018 = "cse-cic-ids2018-aws-flow-csv"
FILE_2017 = "Wednesday-workingHours.pcap_ISCX.csv"
FILE_2018 = "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv"
HEADERS_2017 = (
    "Protocol", "Timestamp", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Label",
)
HEADERS_2018 = (
    "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts",
    "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Label",
)
BASE_ROW = ("17", "2018-03-01 12:00:00", "250000", "2", "1", "18", "4", "Benign")
REPORT_KEYS = (
    "rows_seen", "accepted_rows", "accepted_by_label", "excluded_by_reason", "excluded_by_reason_and_raw_label",
)


def write_capture(tmp_path, name, header, rows):
    path = tmp_path / name
    with path.open("w", encoding="utf-8", newline="") as capture:
        writer = csv.writer(capture)
        writer.writerow(header)
        writer.writerows(rows)
    return path


def normalized_capture(path, source, *, chunk_size=3):
    stream = io.StringIO(newline="")
    report = analyze_source(path, source, chunk_size=chunk_size, output=stream)
    return report, stream.getvalue(), list(csv.DictReader(io.StringIO(stream.getvalue())))


def test_cic_representations_produce_the_same_features_and_keep_metadata_separate(tmp_path):
    time_2017 = "2017-07-05T12:00:00+02:00"
    first = write_capture(
        tmp_path, FILE_2017, (*HEADERS_2017, "Flow ID", "Source IP", "Source Port"),
        [(BASE_ROW[0], time_2017, *BASE_ROW[2:], "synthetic-row", "192.0.2.1", "53000")],
    )
    second = write_capture(tmp_path, FILE_2018, HEADERS_2018, [BASE_ROW])
    report_2017, _, (row_2017,) = normalized_capture(first, SOURCE_2017)
    report_2018, _, (row_2018,) = normalized_capture(second, SOURCE_2018)

    assert tuple(FEATURE_COLUMNS) == (
        "flow_duration_us", "forward_packets", "backward_packets", "forward_payload_bytes",
        "backward_payload_bytes", "packets_per_second", "payload_bytes_per_second",
    )
    for source, name, day, report, row in (
        (SOURCE_2017, FILE_2017, "2017-07-05", report_2017, row_2017),
        (SOURCE_2018, FILE_2018, "2018-03-01", report_2018, row_2018),
    ):
        assert report["rows_seen"] == report["accepted_rows"] == 1
        assert report["accepted_by_label"] == {"BENIGN": 1}
        assert tuple(float(row[field]) for field in FEATURE_COLUMNS) == (250000, 2, 1, 18, 4, 12, 88)
        assert row["dataset_id"] == source
        assert row["capture_id"] == name
        assert day in row["capture_group"]
        assert row["source_row"] == "1"
        assert (row["raw_label"], row["label"], row["target"]) == ("Benign", "BENIGN", "0")

    assert row_2017["source_timestamp"] == time_2017
    assert datetime.fromisoformat(row_2017["timestamp_utc"]) == datetime(2017, 7, 5, 10, tzinfo=timezone.utc)
    assert row_2018["source_timestamp"] == BASE_ROW[1]
    assert datetime.fromisoformat(row_2018["timestamp_local"]) == datetime(2018, 3, 1, 12)
    assert row_2018["timestamp_utc"] == ""
    assert row_2017["capture_group"] != row_2018["capture_group"]


def test_row_dispositions_and_zero_rates_do_not_change_with_chunk_size(tmp_path):
    zero_duration = (*BASE_ROW[:2], "0", "1", "0", "0", "0", "Benign")
    rows = [
        BASE_ROW,
        HEADERS_2018,
        ("17", "too short"),
        (*BASE_ROW[:-1], "?"),
        (*BASE_ROW[:-1], "made-up-class"),
        (*BASE_ROW[:3], "2.5", *BASE_ROW[4:]),
        ("999", *BASE_ROW[1:]),
        (*BASE_ROW[:4], "0", *BASE_ROW[5:]),
        zero_duration,
    ]
    path = write_capture(tmp_path, FILE_2018, HEADERS_2018, rows)
    report, saved_csv, accepted = normalized_capture(path, SOURCE_2018, chunk_size=1)
    repeat, repeat_csv, _ = normalized_capture(path, SOURCE_2018, chunk_size=4)

    assert {key: report[key] for key in REPORT_KEYS} == {key: repeat[key] for key in REPORT_KEYS}
    assert saved_csv == repeat_csv
    assert report["rows_seen"] == 9
    assert report["accepted_rows"] == 2
    assert report["accepted_by_label"] == {"BENIGN": 2}
    assert report["excluded_by_reason"] == {
        "malformed_row": 1, "repeated_header": 1, "missing_label": 1, "unmapped_label": 1,
        "unsupported_protocol": 1, "invalid_features": 1, "inconsistent_counters": 1,
    }
    assert report["excluded_by_reason_and_raw_label"]["unmapped_label"] == {"made-up-class": 1}
    assert [row["source_row"] for row in accepted] == ["1", "9"]
    assert float(accepted[1]["flow_duration_us"]) == 0
    assert accepted[1]["packets_per_second"] == accepted[1]["payload_bytes_per_second"] == ""


def test_optional_timestamp_can_be_absent_in_a_qualified_capture(tmp_path):
    path = write_capture(tmp_path, FILE_2018, (HEADERS_2018[0], *HEADERS_2018[2:]), [(BASE_ROW[0], *BASE_ROW[2:])])
    report, _, (row,) = normalized_capture(path, SOURCE_2018)

    assert report["accepted_rows"] == 1
    assert row["source_timestamp"] == row["timestamp_local"] == row["timestamp_utc"] == ""


@pytest.mark.parametrize(("source", "name"), [("unknown-source", FILE_2018), (SOURCE_2018, "unidentified.csv")])
def test_unrecognized_source_identity_is_rejected(tmp_path, source, name):
    path = write_capture(tmp_path, name, HEADERS_2018, [BASE_ROW])

    with pytest.raises(ValueError):
        analyze_source(path, source)


def test_duplicate_aliases_and_missing_required_headers_are_rejected(tmp_path):
    path = write_capture(tmp_path, FILE_2018, (*HEADERS_2018, "Total Fwd Packets"), [(*BASE_ROW, BASE_ROW[3])])
    with pytest.raises(ValueError):
        analyze_source(path, SOURCE_2018)

    path = write_capture(tmp_path, FILE_2018, HEADERS_2018[:-1], [BASE_ROW[:-1]])
    with pytest.raises(ValueError):
        analyze_source(path, SOURCE_2018)


def test_source_spellings_map_to_the_same_label(tmp_path):
    path_2017 = tmp_path / FILE_2017
    with path_2017.open("w", encoding="cp1252", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(HEADERS_2017)
        writer.writerow((*BASE_ROW[:-1], "Web Attack – XSS"))
    path_2018 = write_capture(tmp_path, FILE_2018, HEADERS_2018, [(*BASE_ROW[:-1], "Brute Force -XSS")])

    for path, source in ((path_2017, SOURCE_2017), (path_2018, SOURCE_2018)):
        report, _, (row,) = normalized_capture(path, source)
        assert report["accepted_by_label"] == {"Web XSS": 1}
        assert row["label"] == "Web XSS" and row["target"] == "1"


def test_source_files_from_the_same_recording_day_share_a_split_group(tmp_path):
    names = ("Friday-WorkingHours-Morning.pcap_ISCX.csv", "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
    groups = []
    for name in names:
        path = write_capture(tmp_path, name, HEADERS_2017, [BASE_ROW])
        groups.append(analyze_source(path, SOURCE_2017)["source"]["capture_group"])

    assert groups == ["cic-ids2017/2017-07-07"] * 2
