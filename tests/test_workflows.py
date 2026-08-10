import unittest

from lab.db import Database
from lab.verify import run_all
from lab.workflows import LabService


class WorkflowTests(unittest.TestCase):
    def test_full_offline_verification(self):
        self.assertEqual(run_all(), 0)

    def test_seed_is_idempotent(self):
        lab = LabService(Database("sqlite:///:memory:"))
        lab.seed()
        lab.seed()
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM users")["count"], 6)
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM devices")["count"], 3)

    def test_endpoint_snapshot_is_recorded(self):
        lab = LabService(Database("sqlite:///:memory:"))
        lab.seed()
        result = lab.run_joiner_mover_leaver()
        self.assertTrue(result["snapshot_id"])
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM device_snapshots")["count"], 1)

    def test_scenarios_are_idempotent_on_replay(self):
        lab = LabService(Database("sqlite:///:memory:"))
        lab.seed()
        for scenario in (lab.run_joiner_mover_leaver, lab.run_suspicious_endpoint, lab.run_vulnerability):
            first = scenario()
            second = scenario()
            self.assertTrue(second.get("idempotent_replay"))
            self.assertEqual(first.get("ticket_id"), second.get("ticket_id"))
        self.assertEqual(lab.db.query_one("SELECT COUNT(*) AS count FROM tickets")["count"], 3)


if __name__ == "__main__":
    unittest.main()
