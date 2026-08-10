import json
import unittest
from pathlib import Path

from lab.api import render_case, render_index
from lab.db import Database
from lab.verify import run_all
from lab.workflows import LabService


class WorkflowTests(unittest.TestCase):
    def test_full_offline_verification(self):
        self.assertEqual(run_all(), 0)

    def test_seed_is_idempotent(self):
        lab = LabService(Database("sqlite:///:memory:"))
        self.addCleanup(lab.db.close)
        lab.seed()
        lab.seed()
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM users")["count"], 6)
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM devices")["count"], 3)

    def test_endpoint_snapshot_is_recorded(self):
        lab = LabService(Database("sqlite:///:memory:"))
        self.addCleanup(lab.db.close)
        lab.seed()
        result = lab.run_joiner_mover_leaver()
        self.assertTrue(result["snapshot_id"])
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM device_snapshots")["count"], 1)

    def test_scenarios_are_idempotent_on_replay(self):
        lab = LabService(Database("sqlite:///:memory:"))
        self.addCleanup(lab.db.close)
        lab.seed()
        for scenario in (lab.run_joiner_mover_leaver, lab.run_suspicious_endpoint, lab.run_vulnerability):
            first = scenario()
            second = scenario()
            self.assertTrue(second.get("idempotent_replay"))
            self.assertEqual(first.get("ticket_id"), second.get("ticket_id"))
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM tickets")["count"], 3)

    def test_grype_fixture_ingestion_is_traceable_and_idempotent(self):
        lab = LabService(Database("sqlite:///:memory:"))
        self.addCleanup(lab.db.close)
        lab.seed()
        fixture = json.loads((Path(__file__).parent.parent / "fixtures/scans/grype-sample.json").read_text())
        first_scan = lab.ingest_scan(fixture, actor=lab.actor("carol.analyst"), correlation_id="scanner-fixture")
        second_scan = lab.ingest_scan(fixture, actor=lab.actor("carol.analyst"), correlation_id="scanner-fixture-replay")
        self.assertNotEqual(first_scan, second_scan)
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM vulnerabilities")["count"], 1)
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM tickets WHERE category = 'vulnerability'")["count"], 1)
        scan = lab.db.query_one("SELECT * FROM scans WHERE id = ?", (first_scan,))
        self.assertEqual(scan["scanner_version"], "0.112.0")
        self.assertEqual(scan["database_version"], "2026-08-10T00:00:00Z")

    def test_case_explorer_renders_operational_landmarks(self):
        lab = LabService(Database("sqlite:///:memory:"))
        self.addCleanup(lab.db.close)
        lab.seed()
        lab.run_joiner_mover_leaver()
        overview = render_index(lab)
        case = render_case(lab, "jml-jordan-lee")
        self.assertIn("Operate the <em>messy middle.</em>", overview)
        self.assertIn("From request to proof", overview)
        self.assertIn("Skip to workspace", overview)
        self.assertIn("Trace timeline", case)
        self.assertIn("Inspect record", case)


if __name__ == "__main__":
    unittest.main()
