package meridian.authorization

# Authorization policy for the lab control plane.
#
# This bundle and lab/policy.py implement the same contract. Neither is a
# comment on the other: tests/test_policy_parity.py generates a matrix of
# decision inputs, evaluates it through both implementations, and fails the
# build when a single allow decision or denial reason disagrees. The Python
# evaluator is the default runtime path so offline verification needs no
# external binary; set LAB_POLICY_ENGINE=opa to route decisions here instead.
#
# Every denial reason below is structural: its presence means deny.

import rego.v1

default allow := false

required_role := {
	"assign_role": {"manager", "helpdesk", "lab_admin"},
	"activate_identity": {"manager", "helpdesk", "lab_admin"},
	"triage_alert": {"soc_analyst", "lab_admin"},
	"execute_containment": {"soc_analyst", "lab_admin"},
	"approve_change": {"approver", "lab_admin"},
	"create_access_review": {"auditor", "lab_admin"},
	"decide_access_review": {"auditor", "manager", "lab_admin"},
	"request_break_glass": {"soc_analyst", "helpdesk", "lab_admin"},
	"close_case": {"manager", "helpdesk", "soc_analyst", "auditor", "lab_admin"},
}

ineligible_posture := {"stale", "unknown", "noncompliant"}

privileged_role := {"approver", "lab_admin"}

# denials returns the set of structural denial reasons for one decision input.
denials(inp) := out if {
	action := object.get(inp, ["request", "action"], "")
	roles := {role | some role in object.get(inp, ["actor", "roles"], [])}
	actor_id := object.get(inp, ["actor", "id"], "")
	mfa := object.get(inp, ["actor", "mfa"], false)
	target := object.get(inp, "target", {})
	now := object.get(inp, ["context", "now"], "")
	required := object.get(required_role, action, set())

	out := union({
		{"required_role_missing" | count(roles & required) == 0},
		{"mfa_required" |
			action in object.keys(required_role)
			mfa != true
		},
		{"privileged_role_requires_lab_admin" |
			action == "assign_role"
			requested := {role | some role in object.get(target, "roles", [])}
			count(requested & privileged_role) > 0
			not "lab_admin" in roles
		},
		{"separation_of_duties_violation" |
			action == "approve_change"
			requester := object.get(target, "requester_user_id", null)
			requester != null
			requester != ""
			requester == actor_id
		},
		{"separation_of_duties_violation" |
			action == "execute_containment"
			approver := object.get(target, "approver_user_id", null)
			approver != null
			approver != ""
			approver == actor_id
		},
		{"valid_approval_missing" |
			action == "execute_containment"
			object.get(target, "approval_status", "") != "approved"
		},
		{"approval_expired" |
			action == "execute_containment"
			object.get(target, "approval_status", "") == "approved"
			expires := object.get(target, "approval_expires_at", null)
			is_string(expires)
			expires != ""
			expires <= now
		},
		{"device_posture_not_eligible" |
			action == "execute_containment"
			object.get(target, "device_posture", "") in ineligible_posture
		},
		{"fresh_verified_evidence_required" |
			action == "close_case"
			object.get(target, "evidence_status", "") != "verified"
		},
	})
}

allow if count(denials(input)) == 0

# decision evaluates a single input. Used by lab/opa.py.
decision := {
	"allow": count(denials(input)) == 0,
	"deny": sort(denials(input)),
}

# batch evaluates input.cases in one process invocation. Used by the parity test.
batch := [entry |
	some case in input.cases
	entry := {
		"allow": count(denials(case)) == 0,
		"deny": sort(denials(case)),
	}
]
