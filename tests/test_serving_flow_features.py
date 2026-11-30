import numpy as np
import pandas as pd
from pandas.testing import assert_frame_equal

from src.pcap_converter import normalize_flow_columns
from src.serving_flow_features import serving_flow_features
from src.training_flow_contract import FEATURE_COLUMNS


def _cic_row(**changes):
    return {
        "Protocol": 17,
        "Flow Duration": 250_000,
        "Total Fwd Packets": 2,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 18,
        "Total Length of Bwd Packets": 4,
        **changes,
    }


def test_cic_aliases_share_the_same_measurements_without_labels_or_uploaded_rates():
    cic2017 = pd.DataFrame([_cic_row(Label="unknown", **{"Flow Packets/s": 0})], index=[12])
    cic2018 = pd.DataFrame(
        [{"Protocol": "17", "Flow Duration": "250000", "Tot Fwd Pkts": "2", "Tot Bwd Pkts": "1",
          "TotLen Fwd Pkts": "18", "TotLen Bwd Pkts": "4", "Flow Byts/s": "ignored"}],
        index=[12],
    )

    first, first_reasons = serving_flow_features(cic2017)
    second, second_reasons = serving_flow_features(cic2018)

    assert_frame_equal(first, second)
    assert tuple(first.columns) == FEATURE_COLUMNS
    assert tuple(first.loc[12]) == (250000, 2, 1, 18, 4, 12, 88)
    assert first_reasons.to_dict() == second_reasons.to_dict() == {12: ""}


def test_nonphysical_rows_are_excluded_without_reordering_or_imputing():
    frame = pd.DataFrame([
        _cic_row(),
        _cic_row(Protocol="unknown"),
        _cic_row(Protocol=1),
        _cic_row(**{"Source IP": "2001:db8::1"}),
        _cic_row(destination_ip="::ffff:192.0.2.1"),
        _cic_row(**{"Total Fwd Packets": 0.5}),
        _cic_row(**{"Total Fwd Packets": 0}),
        _cic_row(**{"Total Length of Fwd Packets": True}),
        _cic_row(**{"Flow Duration": 0}),
    ], index=[19, 3, 6, 11, 2, 5, 7, 8, 1])

    features, reasons = serving_flow_features(frame)

    assert reasons.index.equals(frame.index)
    assert reasons.to_list() == [
        "", "unsupported_protocol", "unsupported_protocol", "unsupported_address_family",
        "unsupported_address_family", "invalid_features", "inconsistent_counters", "invalid_features", "",
    ]
    assert features.index.to_list() == [19, 1]
    assert features.loc[1, ["packets_per_second", "payload_bytes_per_second"]].isna().all()


def test_pcap_conversion_corrects_roundoff_but_excludes_fractional_microseconds():
    raw = pd.DataFrame({
        "flow_duration": [0.001001, 0.001001001], "protocol": [17, 17],
        "tot_fwd_pkts": [2, 2], "tot_bwd_pkts": [1, 1],
        "totlen_fwd_pkts": [18, 18], "totlen_bwd_pkts": [4, 4],
    })
    normalized = normalize_flow_columns(raw, convert_time_units=True)
    assert normalized.loc[0, "Flow Duration"] == np.nextafter(1001.0, -np.inf)

    features, reasons = serving_flow_features(normalized, converted_pcap=True)

    assert features["flow_duration_us"].to_dict() == {0: 1001}
    assert reasons.to_list() == ["", "invalid_features"]
    _, csv_reasons = serving_flow_features(normalized)
    assert csv_reasons.to_list() == ["invalid_features", "invalid_features"]


def test_missing_measurements_and_conflicting_aliases_have_distinct_reasons():
    frame = pd.DataFrame([_cic_row(**{"Tot Fwd Pkts": 3})], index=[12])
    absent = frame.drop(columns=["Protocol", "Tot Fwd Pkts"])

    for case, reason in [(frame, "conflicting_columns"), (absent, "missing_required_columns")]:
        features, reasons = serving_flow_features(case)
        assert features.empty and tuple(features.columns) == FEATURE_COLUMNS
        assert reasons.to_dict() == {12: reason}
