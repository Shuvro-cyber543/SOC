"""Automatic checks for the detection engine.

Run from the project folder:   python -m unittest discover tests -v
"""

import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules import generator, incident_manager, log_analyzer, threat_detector  # noqa: E402


def logins(ip, count, status="failed", start=datetime(2026, 1, 5, 12, 0), gap=20):
    return [f"{start + timedelta(seconds=gap * i)},{ip},admin,{status}" for i in range(count)]


def analyse(lines):
    text = "timestamp,source_ip,username,status\n" + "\n".join(lines)
    events, _ = log_analyzer.parse_upload(text.encode())
    return threat_detector.analyse(events, log_analyzer.load_threat_intel().iloc[0:0])


class DetectionTests(unittest.TestCase):
    def rules(self, lines):
        return sorted(analyse(lines)[1]["rule"])

    def test_brute_force_needs_the_threshold(self):
        self.assertEqual(self.rules(logins("203.0.113.9", 5)), ["brute_force"])
        self.assertEqual(self.rules(logins("203.0.113.9", 4)), ["repeated_failures"])
        self.assertEqual(self.rules(logins("203.0.113.9", 2)), [])

    def test_slow_failures_are_not_brute_force(self):
        self.assertEqual(self.rules(logins("203.0.113.9", 6, gap=600)), [])

    def test_success_after_attack_is_critical(self):
        lines = logins("203.0.113.9", 8)
        lines += logins("203.0.113.9", 1, "success", datetime(2026, 1, 5, 12, 4))
        alerts = analyse(lines)[1]
        self.assertEqual(alerts.iloc[0]["rule"], "account_compromise")
        self.assertEqual(alerts.iloc[0]["severity"], "Critical")

    def test_password_spraying(self):
        lines = [f"2026-01-05 12:00:{i:02d},203.0.113.9,user{i},failed" for i in range(6)]
        self.assertEqual(self.rules(lines), ["password_spray"])

    def test_off_hours_login_only_for_external_ip(self):
        night = datetime(2026, 1, 5, 3, 0)
        self.assertEqual(self.rules(logins("203.0.113.9", 1, "success", night)), ["off_hours_login"])
        self.assertEqual(self.rules(logins("10.0.0.9", 1, "success", night)), [])


class SampleDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        events, intel, cls.history, countries = log_analyzer.load_sample(date(2026, 6, 10))
        cls.events, cls.alerts = threat_detector.analyse(events, intel, countries)

    def test_dates_end_yesterday(self):
        self.assertEqual(self.events["timestamp"].max().date(), date(2026, 6, 9))

    def test_every_rule_has_an_example(self):
        self.assertEqual(set(threat_detector.RULES) - set(self.alerts["rule"]), set())

    def test_all_severities_present(self):
        self.assertTrue({"Critical", "High", "Medium", "Low"} <= set(self.alerts["severity"]))

    def test_status_is_saved_and_reopens_on_new_activity(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "status.json"
            first = incident_manager.build_incidents(self.alerts, "t", self.history, {}).iloc[0]
            incident_manager.set_status(first["key"], "Resolved", "done", first["event_count"], path)
            state = incident_manager.load_state(path)
            table = incident_manager.build_incidents(self.alerts, "t", self.history, state)
            self.assertEqual(table.set_index("key").loc[first["key"], "status"], "Resolved")
            state[first["key"]]["event_count"] -= 1   # as if a new event had arrived
            table = incident_manager.build_incidents(self.alerts, "t", self.history, state)
            self.assertEqual(table.set_index("key").loc[first["key"], "status"], "Open")


class GeneratorAndUploadTests(unittest.TestCase):
    def test_each_scenario_raises_the_expected_alert(self):
        expected = {"brute_force": "brute_force", "compromise": "account_compromise",
                    "password_spray": "password_spray", "port_scan": "port_scan",
                    "malware": "malware_detected"}
        intel = log_analyzer.load_threat_intel()
        for scenario, rule in expected.items():
            for seed in range(5):
                alerts = threat_detector.analyse(generator.generate(scenario, seed=seed), intel)[1]
                self.assertIn(rule, set(alerts["rule"]), f"{scenario} seed {seed}")

    def test_bad_files_give_a_clear_error(self):
        for content in (b"", b"a,b\n1,2\n", b"timestamp,user\nnot-a-date,x\n", b"timestamp,user\n"):
            with self.assertRaises(log_analyzer.LogFormatError):
                log_analyzer.parse_upload(content)

    def test_messy_but_valid_file(self):
        content = (b"Time;SRC_IP;User;Result\n2026-01-05T10:00:00Z;203.0.113.9;a;FAILED\n"
                   b"garbage;203.0.113.9;a;FAILED\n9999-01-01;1.2.3.4;b;ok\n")
        events, notes = log_analyzer.parse_upload(content)
        self.assertEqual(list(events["event_type"]), ["login_failed"])
        self.assertTrue(any("skipped" in n for n in notes))

    def test_example_upload_file(self):
        path = Path(__file__).resolve().parent.parent / "sample_uploads" / "test_auth_log.csv"
        events, _ = log_analyzer.parse_upload(path.read_bytes())
        alerts = threat_detector.analyse(events, log_analyzer.load_threat_intel())[1]
        self.assertIn("account_compromise", set(alerts["rule"]))

    def test_empty_data_is_handled(self):
        events, alerts = threat_detector.analyse(log_analyzer.empty_events(), log_analyzer.load_threat_intel())
        self.assertTrue(events.empty and alerts.empty)
        self.assertTrue(incident_manager.build_incidents(alerts, "x", None, {}).empty)


if __name__ == "__main__":
    unittest.main()
