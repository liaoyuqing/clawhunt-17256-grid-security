"""Role to permission mapping for GridGuard substations.

The baseline ships the mapping for documentation purposes but the request
handlers do not consult it (they trust the role claim inside the token).
"""

ROLE_PERMISSIONS = {
    "operator": {
        "command:read", "command:write", "command:status", "resource:read",
    },
    "operator_admin": {
        "command:read", "command:write", "command:status", "command:delete",
        "resource:read", "export:manage",
    },
    "resource": {"command:read", "command:status"},
    "auditor": {"audit:read", "permission:review"},
    "dpo": {
        "command:read", "resource:read", "pii:read", "audit:read", "export:approve",
        "deletion:manage", "retention:manage", "legal_hold:manage", "permission:review",
    },
    "admin": {"user:manage", "substation:manage"},
    "viewer": {"command:read"},
    # Intentional seeded separation-of-duties finding: this role combines the
    # export requester and export approver capabilities.
    "compliance_lead": {"audit:read", "export:manage", "export:approve"},
}

ROLES = tuple(ROLE_PERMISSIONS.keys())


def permissions_for(role: str) -> frozenset:
    return frozenset(ROLE_PERMISSIONS.get(role, ()))