"""Shared schema and packet-feature checks for capture normalization."""

from importlib.util import find_spec
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import pandas as pd
from pandas.testing import assert_frame_equal

from src.flow_contract import parse_flow_timestamps
from src.pcap_converter import convert_pcap_to_csv, normalize_flow_columns


class FlowSchemaContractTests(unittest.TestCase):
    def test_java_cicflowmeter_display_headers_keep_csv_units(self):
        capture = pd.DataFrame({
            "Src IP": ["192.0.2.1"], "Src Port": [12345], "Dst Port": [443],
            "Flow Duration": [250000], "Flow Byts/s": [80], "Fwd Byts/b Avg": [12],
            "Tot Fwd Pkts": [2], "Fwd Header Len": [24],
        })
        actual = normalize_flow_columns(capture, ["Fwd Header Length.1"], convert_time_units=False)
        self.assertEqual(actual.iloc[0].to_dict(), {
            "Source IP": "192.0.2.1", "Source Port": 12345, "Destination Port": 443,
            "Flow Duration": 250000, "Flow Bytes/s": 80, "Fwd Avg Bytes/Bulk": 12,
            "Total Fwd Packets": 2, "Fwd Header Length": 24, "Fwd Header Length.1": 24,
        })

    def test_equivalent_aliases_prefer_canonical_source_columns(self):
        capture = pd.DataFrame({
            "flow_duration": ["50", "75"],
            "  FLOW DURATION  ": [50, 75],
            " src_ip ": ["192.0.2.1", "192.0.2.2"],
            "TOTAL BWD PACKETS": [3, 0],
            "label": ["BENIGN", None],
        })
        normalized = normalize_flow_columns(capture, convert_time_units=False)

        self.assertEqual(normalized["Flow Duration"].tolist(), [50, 75])
        self.assertEqual(normalized["Source IP"].tolist(), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(normalized.columns.tolist(), [
            "Flow Duration", "Source IP", "TOTAL BWD PACKETS", "Label",
        ])

    def test_conflicting_aliases_are_rejected_instead_of_picking_a_value(self):
        first = pd.DataFrame({"Flow Duration": [1.0], "flow_duration": [2.0]})
        second = pd.DataFrame({"Flow Duration": ["malformed"], "flow_duration": ["unavailable"]})
        third = pd.DataFrame({"Flow ID": ["001"], "flow_id": [1]})
        boolean_count = pd.DataFrame({"Total Fwd Packets": [1], "tot_fwd_pkts": [True]})

        for capture in (first, second, third, boolean_count):
            with self.subTest(headers=capture.columns.tolist()):
                with self.assertRaisesRegex(ValueError, "Conflicting flow columns"):
                    normalize_flow_columns(capture, convert_time_units=False)

    def test_duplicate_csv_headers_are_checked_after_pandas_renaming(self):
        good = pd.read_csv(StringIO("dst_ip,dst_ip\n192.0.2.10,192.0.2.10\n"))
        bad = pd.read_csv(StringIO("dst_ip ,dst_ip \n192.0.2.10,192.0.2.11\n"))
        normalized = normalize_flow_columns(good, convert_time_units=False)

        self.assertEqual(normalized.columns.tolist(), ["Destination IP"])
        with self.assertRaisesRegex(ValueError, "Conflicting flow columns"):
            normalize_flow_columns(bad, convert_time_units=False)

    def test_known_cic_duplicate_is_preserved_or_restored(self):
        expected = ["Fwd Header Length", "Fwd Header Length.1"]
        capture = pd.DataFrame({"fwd_header_len.1": [20, 40]})
        normalized = normalize_flow_columns(capture, expected, convert_time_units=False)

        self.assertEqual(normalized["Fwd Header Length"].tolist(), [20, 40])
        self.assertEqual(normalized["Fwd Header Length.1"].tolist(), [20, 40])
        capture["Fwd Header Length"] = [40, 40]
        with self.assertRaisesRegex(ValueError, "CIC duplicate differs"):
            normalize_flow_columns(capture, expected, convert_time_units=False)

    def test_csv_and_converter_units_align_without_rescaling_packet_rates(self):
        cic = pd.DataFrame({
            "Flow Duration": [250_000],
            "Flow IAT Mean": [125_000],
            "Flow Packets/s": [4],
            "Fwd Header Length": [8],
        })
        extracted = pd.DataFrame({
            "flow_duration": [0.25],
            "flow_iat_mean": [0.125],
            "flow_pkts_s": [4],
            "fwd_header_len": [8],
        })
        columns = [*cic.columns, "Fwd Header Length.1"]
        actual_cic = normalize_flow_columns(cic, columns, convert_time_units=False)
        actual_extracted = normalize_flow_columns(extracted, columns, convert_time_units=True)

        assert_frame_equal(actual_extracted[columns], actual_cic[columns], check_dtype=False)

    @unittest.skipUnless(
        find_spec("cicflowmeter") and find_spec("scapy"),
        "PCAP conversion requires optional capture dependencies",
    )
    def test_benign_udp_capture_matches_reference_csv(self):
        from scapy.all import Ether, IP, Raw, UDP, wrpcap

        client_mac = "02:00:00:00:00:01"
        server_mac = "02:00:00:00:00:02"
        request = (
            Ether(src=client_mac, dst=server_mac) / IP(src="192.0.2.1", dst="192.0.2.2")
            / UDP(sport=12345, dport=9000) / Raw(b"heartbeat")
        )
        response = (
            Ether(src=server_mac, dst=client_mac) / IP(src="192.0.2.2", dst="192.0.2.1")
            / UDP(sport=9000, dport=12345) / Raw(b"okay")
        )
        request.time = 1_700_000_000.125
        # Distinct capture records can have identical bytes and timestamps.
        repeat_request = request.copy()
        repeat_request.time = request.time
        response.time = request.time + 0.25
        reference_csv = pd.DataFrame({
            "Source IP": ["192.0.2.1"],
            "Destination IP": ["192.0.2.2"],
            "Source Port": [12345],
            "Destination Port": [9000],
            "Protocol": [17],
            "Timestamp": ["2023-11-15T03:43:20.125000+05:30"],
            "Flow Duration": [250_000],
            "Total Fwd Packets": [2],
            "Total Backward Packets": [1],
            "Total Length of Fwd Packets": [18],
            "Total Length of Bwd Packets": [4],
            "Fwd Header Length": [16],
            "Fwd Header Length.1": [16],
            "Bwd Header Length": [8],
            "Flow Packets/s": [12],
            "Flow Bytes/s": [88],
        })
        columns = list(reference_csv.columns)
        reference = normalize_flow_columns(reference_csv, columns, convert_time_units=False)
        reference["Timestamp"] = parse_flow_timestamps(reference["Timestamp"])
        packets = [request, repeat_request, response]
        padded_packets = [Ether(bytes(packet).ljust(60, b"\x00")) for packet in packets]
        for padded, packet in zip(padded_packets, packets, strict=True):
            padded.time = packet.time

        with TemporaryDirectory() as directory:
            capture_path = Path(directory) / "heartbeat.pcap"
            csv_path = Path(directory) / "heartbeat.csv"
            for case, frames in (("unpadded", packets), ("padded", padded_packets)):
                with self.subTest(frame_format=case):
                    wrpcap(str(capture_path), frames)
                    output_path = convert_pcap_to_csv(capture_path, csv_path)
                    actual = normalize_flow_columns(
                        pd.read_csv(output_path), columns, convert_time_units=True,
                    )
                    self.assertEqual(actual.loc[0, "Timestamp"], "2023-11-14T22:13:20.125000+00:00")
                    actual["Timestamp"] = parse_flow_timestamps(actual["Timestamp"])
                    assert_frame_equal(actual[columns], reference[columns], check_dtype=False)

