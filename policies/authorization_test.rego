package meridian.authorization

import rego.v1

test_containment_requires_approval if {
  not allow with input as {
    "actor": {"id": "analyst", "roles": ["soc_analyst"], "mfa": true},
    "request": {"action": "execute_containment"},
    "target": {"requester_user_id": "analyst", "approver_user_id": "approver", "approval_status": "missing", "device_posture": "healthy"}
  }
}

test_independent_approval_allows_containment if {
  allow with input as {
    "actor": {"id": "analyst", "roles": ["soc_analyst"], "mfa": true},
    "request": {"action": "execute_containment"},
    "target": {"requester_user_id": "analyst", "approver_user_id": "approver", "approval_status": "approved", "device_posture": "healthy"}
  }
}
