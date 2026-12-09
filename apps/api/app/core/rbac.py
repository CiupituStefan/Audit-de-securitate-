"""Role-based access control.

Roles are assigned per organisation membership (tenant). A separate global
``is_platform_admin`` flag on the user grants platform administration.

Permissions are coarse-grained strings checked by ``require_permission``. Each
future module adds its permissions here so that the full matrix is reviewable in
one place (see SECURITY.md).
"""

from __future__ import annotations

from enum import StrEnum


class OrganizationKind(StrEnum):
    PROVIDER = "provider"  # the audit firm operating audits
    CLIENT = "client"  # an audited organisation


class Role(StrEnum):
    ORG_ADMIN = "org_admin"
    LEAD_AUDITOR = "lead_auditor"
    AUDITOR = "auditor"
    CLIENT_ADMIN = "client_admin"
    CLIENT_USER = "client_user"
    VIEWER = "viewer"


class Permission(StrEnum):
    ORG_READ = "org:read"
    ORG_MANAGE = "org:manage"
    MEMBERS_READ = "members:read"
    MEMBERS_MANAGE = "members:manage"
    AUDIT_LOG_READ = "audit_log:read"
    DASHBOARD_AUDITOR = "dashboard:auditor"
    DASHBOARD_CLIENT = "dashboard:client"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ORG_ADMIN: frozenset(Permission),
    Role.LEAD_AUDITOR: frozenset(
        {
            Permission.ORG_READ,
            Permission.MEMBERS_READ,
            Permission.AUDIT_LOG_READ,
            Permission.DASHBOARD_AUDITOR,
        }
    ),
    Role.AUDITOR: frozenset({Permission.ORG_READ, Permission.DASHBOARD_AUDITOR}),
    Role.CLIENT_ADMIN: frozenset(
        {
            Permission.ORG_READ,
            Permission.MEMBERS_READ,
            Permission.MEMBERS_MANAGE,
            Permission.AUDIT_LOG_READ,
            Permission.DASHBOARD_CLIENT,
        }
    ),
    Role.CLIENT_USER: frozenset({Permission.ORG_READ, Permission.DASHBOARD_CLIENT}),
    Role.VIEWER: frozenset({Permission.ORG_READ}),
}

# Roles allowed in each organisation kind (auditor roles only in provider orgs).
ROLES_BY_KIND: dict[OrganizationKind, frozenset[Role]] = {
    OrganizationKind.PROVIDER: frozenset(
        {Role.ORG_ADMIN, Role.LEAD_AUDITOR, Role.AUDITOR, Role.VIEWER}
    ),
    OrganizationKind.CLIENT: frozenset(
        {Role.ORG_ADMIN, Role.CLIENT_ADMIN, Role.CLIENT_USER, Role.VIEWER}
    ),
}

# Roles considered privileged: MFA is mandatory for them.
PRIVILEGED_ROLES: frozenset[Role] = frozenset(
    {Role.ORG_ADMIN, Role.LEAD_AUDITOR, Role.AUDITOR, Role.CLIENT_ADMIN}
)


def has_permission(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())
