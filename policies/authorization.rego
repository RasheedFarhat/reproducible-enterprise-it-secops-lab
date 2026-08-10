package meridian.authorization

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
}

has_role if {
  some role in input.actor.roles
  role in required_role[input.request.action]
}

has_mfa if {
  input.actor.mfa == true
}

independent if {
  input.target.requester_user_id != input.actor.id
}

independent_approver if {
  input.target.approver_user_id != input.actor.id
}

approval_valid if {
  input.target.approval_status == "approved"
  not input.target.approval_expired
}

device_eligible if {
  input.target.device_posture != "stale"
  input.target.device_posture != "unknown"
  input.target.device_posture != "noncompliant"
}

allow if {
  has_role
  has_mfa
  input.request.action != "execute_containment"
}

allow if {
  input.request.action == "execute_containment"
  has_role
  has_mfa
  independent_approver
  approval_valid
  device_eligible
}

reasons contains "required_role_present" if has_role
reasons contains "mfa_present" if has_mfa
reasons contains "independent_actor" if independent
reasons contains "valid_approval_present" if approval_valid
reasons contains "device_posture_eligible" if device_eligible
