package meridian.authorization

import rego.v1

# One case per structural denial reason, plus the allow path each one blocks.
# tests/test_policy_parity.py separately proves that lab/policy.py reaches the
# same verdicts, so a change here that is not mirrored in Python fails the build.

analyst := {"id": "analyst", "roles": ["soc_analyst"], "mfa": true}

approved_containment := {
	"requester_user_id": "analyst",
	"approver_user_id": "approver",
	"approval_status": "approved",
	"device_posture": "healthy",
}

test_containment_requires_approval if {
	deny := denials({
		"actor": analyst,
		"request": {"action": "execute_containment"},
		"target": json.patch(approved_containment, [{"op": "replace", "path": "/approval_status", "value": "missing"}]),
	})
	"valid_approval_missing" in deny
}

test_independent_approval_allows_containment if {
	allow with input as {
		"actor": analyst,
		"request": {"action": "execute_containment"},
		"target": approved_containment,
	}
}

test_expired_approval_is_denied if {
	deny := denials({
		"actor": analyst,
		"request": {"action": "execute_containment"},
		"target": json.patch(approved_containment, [{"op": "add", "path": "/approval_expires_at", "value": "2026-01-01T00:00:00Z"}]),
		"context": {"now": "2026-08-10T00:00:00Z"},
	})
	"approval_expired" in deny
}

test_unexpired_approval_is_allowed if {
	allow with input as {
		"actor": analyst,
		"request": {"action": "execute_containment"},
		"target": json.patch(approved_containment, [{"op": "add", "path": "/approval_expires_at", "value": "2026-12-01T00:00:00Z"}]),
		"context": {"now": "2026-08-10T00:00:00Z"},
	}
}

test_self_approved_containment_is_denied if {
	deny := denials({
		"actor": analyst,
		"request": {"action": "execute_containment"},
		"target": json.patch(approved_containment, [{"op": "replace", "path": "/approver_user_id", "value": "analyst"}]),
	})
	"separation_of_duties_violation" in deny
}

test_self_approved_change_is_denied if {
	deny := denials({
		"actor": {"id": "approver", "roles": ["approver"], "mfa": true},
		"request": {"action": "approve_change"},
		"target": {"requester_user_id": "approver"},
	})
	"separation_of_duties_violation" in deny
}

test_ineligible_device_posture_is_denied if {
	deny := denials({
		"actor": analyst,
		"request": {"action": "execute_containment"},
		"target": json.patch(approved_containment, [{"op": "replace", "path": "/device_posture", "value": "stale"}]),
	})
	"device_posture_not_eligible" in deny
}

test_missing_role_is_denied if {
	deny := denials({
		"actor": {"id": "erin", "roles": ["employee"], "mfa": true},
		"request": {"action": "triage_alert"},
		"target": {},
	})
	"required_role_missing" in deny
}

test_unknown_action_is_denied if {
	deny := denials({
		"actor": {"id": "root", "roles": ["lab_admin"], "mfa": true},
		"request": {"action": "drop_database"},
		"target": {},
	})
	"required_role_missing" in deny
}

test_missing_mfa_is_denied if {
	deny := denials({
		"actor": {"id": "analyst", "roles": ["soc_analyst"], "mfa": false},
		"request": {"action": "triage_alert"},
		"target": {},
	})
	"mfa_required" in deny
}

test_privileged_role_grant_requires_lab_admin if {
	deny := denials({
		"actor": {"id": "alice", "roles": ["manager"], "mfa": true},
		"request": {"action": "assign_role"},
		"target": {"roles": ["approver"]},
	})
	"privileged_role_requires_lab_admin" in deny
}

test_lab_admin_may_grant_privileged_role if {
	allow with input as {
		"actor": {"id": "root", "roles": ["lab_admin"], "mfa": true},
		"request": {"action": "assign_role"},
		"target": {"roles": ["approver"]},
	}
}

test_manager_may_grant_unprivileged_role if {
	allow with input as {
		"actor": {"id": "alice", "roles": ["manager"], "mfa": true},
		"request": {"action": "assign_role"},
		"target": {"roles": ["employee"]},
	}
}

test_close_case_requires_verified_evidence if {
	deny := denials({
		"actor": {"id": "alice", "roles": ["manager"], "mfa": true},
		"request": {"action": "close_case"},
		"target": {"evidence_status": "review_required"},
	})
	"fresh_verified_evidence_required" in deny
}

test_close_case_with_verified_evidence_is_allowed if {
	allow with input as {
		"actor": {"id": "alice", "roles": ["manager"], "mfa": true},
		"request": {"action": "close_case"},
		"target": {"evidence_status": "verified"},
	}
}

test_absent_target_fields_do_not_silently_allow if {
	deny := denials({
		"actor": analyst,
		"request": {"action": "execute_containment"},
		"target": {},
	})
	"valid_approval_missing" in deny
}
