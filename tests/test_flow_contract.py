import unittest

import pandas as pd

from src.flow_contract import normalize_flow_labels, parse_flow_timestamps


class FlowContractTests(unittest.TestCase):
    def test_mixed_timestamps_share_utc_and_preserve_row_index(self):
        values = pd.Series([
            "03/07/2017 1:04:05 PM",
            "2017-07-03T18:34:05+05:30",
            "2017/07/03 13:04:05.123456Z",
            "2017-07-03 13:04:05",
            "2017-07-03",
            1499087045,
            "31/02/2017 00:00",
            "invalid",
        ], index=[2, 5, 5, 9, 3, 8, 8, 1])
        expected = pd.Series([
            pd.Timestamp("2017-07-03T13:04:05Z"),
            pd.Timestamp("2017-07-03T13:04:05Z"),
            pd.Timestamp("2017-07-03T13:04:05.123456Z"),
            pd.Timestamp("2017-07-03T13:04:05Z"),
            pd.NaT, pd.NaT, pd.NaT, pd.NaT,
        ], index=values.index, dtype="datetime64[ns, UTC]")
        parsed = parse_flow_timestamps(values)
        pd.testing.assert_series_equal(parsed, expected)
        pd.testing.assert_series_equal(parse_flow_timestamps(parsed), expected)

    def test_known_spelling_variants_are_canonicalized(self):
        values = [" benign ", "Portscan", "web attack \x96 xss", "Web Attack â€“ Brute Force"]
        self.assertEqual(
            normalize_flow_labels(values).tolist(),
            ["BENIGN", "PortScan", "Web Attack – XSS", "Web Attack – Brute Force"],
        )

    def test_unlabeled_rows_and_novel_classes_remain_distinct(self):
        values = pd.Series(
            [" ", None, "NULL", "UnKnown ", "Unlabeled", "UnLaBeLlEd", "?", "-",
             " New Family ", "Unknown attack", "ATTACK", "0"],
            index=range(10, 22),
        )
        result = normalize_flow_labels(values)
        self.assertTrue(result.index.equals(values.index))
        self.assertTrue(result.iloc[:8].isna().all())
        self.assertEqual(result.iloc[8:].tolist(), ["New Family", "Unknown attack", "ATTACK", "0"])
