"""Invariants that must hold across a full corpus, not just three scenarios.

Numbers published in docs/MEASUREMENTS.md are only trustworthy if something
re-derives them.  These tests run a smaller corpus (fast enough for CI on both
engines) and assert the properties that must hold at any volume, plus the
determinism the published figures depend on.
"""

from __future__ import annotations

import unittest

from lab.corpus import DEFAULT_SEED, generate, run
from tests.support import test_database


COUNT = 200


class CorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = test_database()
        cls.result = run(count=COUNT, seed=DEFAULT_SEED, db=cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def test_generation_is_deterministic(self):
        self.assertEqual(generate(COUNT, DEFAULT_SEED), generate(COUNT, DEFAULT_SEED))
        self.assertNotEqual(generate(COUNT, DEFAULT_SEED), generate(COUNT, DEFAULT_SEED + 1))

    def test_corpus_is_large_enough_to_measure(self):
        self.assertGreaterEqual(self.result["unique_events_accepted"], COUNT)
        self.assertGreater(self.result["alerts"], 50)
        self.assertGreater(self.result["privileged_attempts"], 10)

    def test_replayed_envelopes_are_rejected_not_absorbed(self):
        self.assertGreater(self.result["duplicate_events_rejected"], 0)
        self.assertEqual(
            self.result["events_submitted"],
            self.result["unique_events_accepted"] + self.result["duplicate_events_rejected"],
        )

    def test_benign_alerts_never_open_tickets(self):
        self.assertGreater(self.result["benign_alerts"], 0)
        self.assertEqual(self.result["benign_alerts_that_opened_a_ticket"], 0)

    def test_every_actionable_alert_gets_exactly_one_ticket(self):
        self.assertEqual(self.result["actionable_alerts"], self.result["alert_ticket_links"])
        self.assertEqual(self.result["actionable_alerts"], self.result["security_incident_tickets"])

    def test_malformed_events_dead_letter_instead_of_corrupting_state(self):
        self.assertGreater(self.result["events_dead_lettered"], 0)
        self.assertEqual(self.result["audit_chain"], "valid")

    def test_every_control_denies_something_and_allows_something(self):
        self.assertGreater(self.result["privileged_attempts_denied"], 0)
        self.assertGreater(self.result["privileged_attempts_allowed"], 0)
        self.assertEqual(
            self.result["privileged_attempts"],
            self.result["privileged_attempts_allowed"] + self.result["privileged_attempts_denied"],
        )
        # Each denial reason below corresponds to one control the corpus probes.
        # A missing key means that control was never exercised, which would make
        # the published denial table misleading.
        self.assertEqual(
            set(self.result["denials_by_reason"]),
            {"required_role_missing", "separation_of_duties_violation", "valid_approval_missing",
             "device_posture_not_eligible", "fresh_verified_evidence_required"},
        )

    def test_audit_chain_holds_over_the_whole_corpus(self):
        self.assertGreater(self.result["audit_records"], 200)
        self.assertEqual(self.result["audit_chain"], "valid")


if __name__ == "__main__":
    unittest.main()
