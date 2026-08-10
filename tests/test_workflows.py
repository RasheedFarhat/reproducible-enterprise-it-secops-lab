import json
import unittest
from pathlib import Path

from lab.api import render_case, render_index
from lab.verify import run_all
from lab.workflows import LabService
from tests.support import test_database


class WorkflowTests(unittest.TestCase):
    def lab(self) -> LabService:
        """A LabService on a fresh database for the configured engine."""
        service = LabService(test_database())
        self.addCleanup(service.db.close)
        return service

    def test_full_offline_verification(self):
        db = test_database()
        self.addCleanup(db.close)
        self.assertEqual(run_all(db), 0)

    def test_seed_is_idempotent(self):
        lab = self.lab()
        lab.seed()
        lab.seed()
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM users")["count"], 6)
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM devices")["count"], 3)

    def test_endpoint_snapshot_is_recorded(self):
        lab = self.lab()
        lab.seed()
        result = lab.run_joiner_mover_leaver()
        self.assertTrue(result["snapshot_id"])
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM device_snapshots")["count"], 1)

    def test_scenarios_are_idempotent_on_replay(self):
        lab = self.lab()
        lab.seed()
        for scenario in (lab.run_joiner_mover_leaver, lab.run_suspicious_endpoint, lab.run_vulnerability):
            first = scenario()
            second = scenario()
            self.assertTrue(second.get("idempotent_replay"))
            self.assertEqual(first.get("ticket_id"), second.get("ticket_id"))
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM tickets")["count"], 3)

    def test_grype_fixture_ingestion_is_traceable_and_idempotent(self):
        lab = self.lab()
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

    def test_case_explorer_reflects_underlying_records(self):
        """The case view must render the data, not just the page furniture."""
        lab = self.lab()
        lab.seed()
        lab.run_joiner_mover_leaver()
        lab.run_suspicious_endpoint()

        overview = render_index(lab)
        metrics = lab.metrics()
        self.assertIn("jml-jordan-lee", overview)
        self.assertIn("endpoint-known-suspicious", overview)
        self.assertIn(f"{metrics['policy_denials']} denied", overview)

        case = render_case(lab, "endpoint-known-suspicious")
        trace = lab.trace("endpoint-known-suspicious")
        record_count = sum(len(trace[key]) for key in
                           ("events", "alerts", "tickets", "changes", "approvals",
                            "policy_decisions", "audit", "evidence"))
        self.assertIn(f"{record_count} linked records", case)
        self.assertIn(f"<strong>{len(trace['tickets'])}</strong>", case)
        # This scenario deliberately trips the approval gate twice, so the case
        # must surface the denials rather than presenting a clean trace.
        denied = len([row for row in trace["audit"] if row.get("outcome") == "denied"])
        self.assertGreaterEqual(denied, 1)
        self.assertIn(f"{denied} denials", case)
        self.assertIn("review", case)

    def test_case_view_of_unknown_correlation_is_empty_not_broken(self):
        lab = self.lab()
        lab.seed()
        case = render_case(lab, "no-such-correlation")
        self.assertIn("No trace records found", case)
        self.assertIn("0 linked records", case)

    def test_case_view_escapes_untrusted_correlation_ids(self):
        lab = self.lab()
        lab.seed()
        hostile = "<script>alert(1)</script>"
        case = render_case(lab, hostile)
        self.assertNotIn(hostile, case)
        self.assertIn("&lt;script&gt;", case)


if __name__ == "__main__":
    unittest.main()
