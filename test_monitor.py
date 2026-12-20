import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests
from monitor import analyze, get_stats, read_alerts, risk, VT_URL

CFG = json.loads(Path("config.example.json").read_text())
IP = "192.0.2.1"


class AnalysisTests(unittest.TestCase):
    def test_limit(self):
        self.assertEqual(risk(100, 100, CFG["levels"])[0], 100)

    def test_boundaries(self):
        for count, hits, expected in [(4, 0, "Низкий"), (5, 0, "Средний"),
                                      (10, 0, "Высокий"), (5, 5, "Критический")]:
            self.assertEqual(risk(count, hits, CFG["levels"])[1], expected)

    def test_below_threshold(self):
        self.assertEqual(analyze({IP: 1}, {IP: 0}, CFG), [])

    def test_match_by_ip(self):
        other = "192.0.2.2"
        rows = analyze({IP: 1, other: 1}, {other: 3, IP: 0}, CFG)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["ip"], rows[0]["risk_score"]), (other, 35))

    def test_missing_verdict(self):
        row = analyze({IP: 2}, {}, CFG)[0]
        self.assertIsNone(row["malicious"])
        self.assertEqual(row["risk_score"], 10)

    def test_bad_line(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            path.write_text('broken\n{"event_type":"flow"}\n'
                            '{"event_type":"alert","src_ip":"192.0.2.1"}')
            with self.assertLogs(level="WARNING"):
                self.assertEqual(read_alerts(path), ([IP], "partial"))

    def test_missing_log(self):
        with tempfile.TemporaryDirectory() as folder, self.assertLogs(level="WARNING"):
            self.assertEqual(read_alerts(Path(folder) / "missing"), ([], "error"))

    @patch("monitor.requests.get")
    def test_rate_limit(self, get):
        get.return_value.status_code = 429
        with self.assertLogs(level="WARNING"):
            self.assertEqual(get_stats(["1.1.1.1", "8.8.8.8"], VT_URL, "test", 2), {})
        self.assertEqual(get.call_count, 1)

    @patch("monitor.requests.get")
    def test_recovery(self, get):
        reply = Mock(status_code=200)
        reply.json.return_value = {"data": {"id": "8.8.8.8", "attributes": {
            "last_analysis_stats": {"malicious": 0}}}}
        get.side_effect = [requests.Timeout(), requests.ConnectionError(), reply]
        with self.assertLogs(level="WARNING"):
            result = get_stats(["1.1.1.1", "1.0.0.1", "8.8.8.8"], VT_URL, "test", 2)
        self.assertEqual(result, {"8.8.8.8": 0})


if __name__ == "__main__":
    unittest.main()
