"""Cross-implementation parity for the authorization contract.

``lab/policy.py`` and ``policies/authorization.rego`` are two implementations of
one contract.  Two implementations are worth having only if something proves
they agree, so this test generates a decision matrix, evaluates it through both,
and fails on the first disagreement in either the allow verdict or the set of
denial reasons.

The matrix is a full cross product of actors, actions, and targets rather than a
hand-picked list, because the drift this test exists to catch is the kind nobody
thinks to write a case for.  When opa is not installed the parity assertions
cannot run and are skipped; CI installs opa so the skip never masks a failure
there.
"""

from __future__ import annotations

import itertools
import os
import unittest

from lab import opa
from lab.policy import REQUIRED_ROLES, Actor, decide_python, decision_input


NOW = "2026-08-10T00:00:00Z"

ACTORS = [
    Actor("analyst", "carol.analyst", frozenset({"soc_analyst"}), True),
    Actor("analyst-nomfa", "carol.nomfa", frozenset({"soc_analyst"}), False),
    Actor("alice", "alice.manager", frozenset({"manager"}), True),
    Actor("bob", "bob.helpdesk", frozenset({"helpdesk"}), True),
    Actor("approver", "diana.approver", frozenset({"approver"}), True),
    Actor("eve", "eve.auditor", frozenset({"auditor"}), True),
    Actor("erin", "erin.employee", frozenset({"employee"}), True),
    Actor("root", "root.admin", frozenset({"lab_admin"}), True),
    Actor("root-nomfa", "root.nomfa", frozenset({"lab_admin"}), False),
    Actor("multi", "multi.role", frozenset({"manager", "auditor"}), True),
]

ACTIONS = sorted(REQUIRED_ROLES) + ["drop_database", ""]

TARGETS = [
    {},
    {"roles": ["employee"]},
    {"roles": ["approver"]},
    {"roles": ["lab_admin", "employee"]},
    {"roles": []},
    {"requester_user_id": "analyst"},
    {"requester_user_id": "someone-else"},
    {"requester_user_id": None},
    {"approval_status": "approved", "approver_user_id": "approver", "device_posture": "healthy"},
    {"approval_status": "approved", "approver_user_id": "analyst", "device_posture": "healthy"},
    {"approval_status": "missing", "approver_user_id": "approver", "device_posture": "healthy"},
    {"approval_status": "approved", "approver_user_id": "approver", "device_posture": "stale"},
    {"approval_status": "approved", "approver_user_id": "approver", "device_posture": None},
    {"approval_status": "approved", "approver_user_id": "approver",
     "approval_expires_at": "2026-01-01T00:00:00Z", "device_posture": "healthy"},
    {"approval_status": "approved", "approver_user_id": "approver",
     "approval_expires_at": "2026-12-01T00:00:00Z", "device_posture": "healthy"},
    {"approval_status": "approved", "approver_user_id": "approver",
     "approval_expires_at": None, "device_posture": "healthy"},
    {"evidence_status": "verified"},
    {"evidence_status": "review_required"},
    {"evidence_status": "missing"},
]


def matrix() -> list[tuple[Actor, str, dict]]:
    cases = [(actor, action, target)
             for actor, action, target in itertools.product(ACTORS, ACTIONS, TARGETS)]
    cases.append((None, "close_case", {"evidence_status": "verified"}))
    cases.append((None, "execute_containment", {"approval_status": "approved"}))
    return cases


class PolicyParityTests(unittest.TestCase):
    def test_matrix_is_broad_enough_to_be_meaningful(self):
        cases = matrix()
        self.assertGreater(len(cases), 1000)
        verdicts = {decide_python(action, actor, target=target,
                                  context={"now": NOW}).allow
                    for actor, action, target in cases}
        # A matrix that only ever denies would pass parity trivially.
        self.assertEqual(verdicts, {True, False})

    def test_every_denial_reason_is_exercised(self):
        from lab.policy import STRUCTURAL_DENIALS

        seen: set[str] = set()
        for actor, action, target in matrix():
            seen.update(decide_python(action, actor, target=target,
                                      context={"now": NOW}).denials)
        self.assertEqual(seen, set(STRUCTURAL_DENIALS))

    def test_python_and_rego_agree_on_every_case(self):
        if not opa.available():
            if os.environ.get("REQUIRE_OPA") == "1":
                self.fail("REQUIRE_OPA=1 but no opa binary was found, so parity was never checked")
            self.skipTest("opa binary not installed")
        cases = matrix()
        inputs = [decision_input(actor, action, target=target, context={"now": NOW})
                  for actor, action, target in cases]
        rego_results = opa.evaluate_batch(inputs)
        self.assertEqual(len(rego_results), len(cases))

        mismatches = []
        for (actor, action, target), (rego_allow, rego_deny) in zip(cases, rego_results):
            python = decide_python(action, actor, target=target, context={"now": NOW})
            if python.allow != rego_allow or python.denials != rego_deny:
                mismatches.append(
                    f"actor={actor.username if actor else 'system'} action={action!r} "
                    f"target={target} python=({python.allow}, {list(python.denials)}) "
                    f"rego=({rego_allow}, {list(rego_deny)})"
                )
        self.assertEqual(mismatches, [], "\n".join(["policy implementations disagree:"] + mismatches[:20]))


if __name__ == "__main__":
    unittest.main()
