"""Role-based access control.

Roles are assigned per organisation membership (tenant). A separate global
``is_platform_admin`` flag on the user grants platform administration.

Permissions are coarse-grained strings checked by ``require_permission``. Each
future module adds its permissions here so that the full matrix is reviewable in
one place (see SECURITY.md).
"""

from __future__ import annotations

from enum import StrEnum

from app.core.audit_domain import TeamRole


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
    # Sprint 19: ask for the removal of a person, look for people without an account.
    PERSON_DATA_MANAGE = "person_data:manage"
    AUDIT_LOG_READ = "audit_log:read"
    DASHBOARD_AUDITOR = "dashboard:auditor"
    DASHBOARD_CLIENT = "dashboard:client"
    # Sprint 02 — audit management, scope, authorization, asset inventory.
    AUDIT_READ = "audit:read"
    AUDIT_MANAGE = "audit:manage"  # create/edit audits, status transitions (provider side)
    SCOPE_MANAGE = "scope:manage"  # draft and submit scope versions (provider side)
    SCOPE_APPROVE = "scope:approve"  # approve/reject scope versions (client side only)
    AUTHORIZATION_MANAGE = "authorization:manage"  # record authorizations (provider side)
    AUTHORIZATION_APPROVE = "authorization:approve"  # approve authorizations (client side only)
    ASSET_READ = "asset:read"
    ASSET_MANAGE = "asset:manage"
    ASSET_VERIFY = "asset:verify"  # record technical verification (provider side only)
    # Sprint 03 — audit teams, review, ownership verification.
    TEAM_MANAGE = "team:manage"  # assign audit team members (provider side)
    AUDIT_REVIEW = "audit:review"  # independent review / completion (team reviewer only)
    OWNERSHIP_MANAGE = "ownership:manage"  # domain TXT challenges, IP attestations (client)
    OWNERSHIP_CONFIRM = "ownership:confirm"  # confirm IP range attestations (client)
    # Sprint 04 — hybrid technical audit engine.
    TECHNICAL_EXECUTE = "technical:execute"  # request authorized checks (provider, team-bound)
    FINDING_REVIEW = "finding:review"  # confirm / reject scanner findings (provider)
    TECHNICAL_STOP = "technical:stop"  # emergency stop of technical execution (both sides)
    AGENT_MANAGE = "agent:manage"  # enrol / revoke local agents (client, own infrastructure)
    TECHNICAL_CONSENT = "technical:consent"  # approve profiles needing extra consent (client)
    # Sprint 05 — vulnerability workflow (client side). Auditor decisions reuse
    # finding:review; feed synchronisation and risk models are platform-admin only.
    VULN_REMEDIATE = "vuln:remediate"  # remediation progress, evidence, exception requests
    VULN_EXCEPTION_APPROVE = "vuln:exception_approve"  # approve/reject exceptions (four-eyes)
    # Sprint 06 — reporting and compliance (provider side, team-gated). Approving a report
    # reuses audit:review (team reviewer, never the lead, never the author).
    REPORT_MANAGE = "report:manage"  # generate versions, edit drafts, submit, sign, publish
    COMPLIANCE_ASSESS = "compliance:assess"  # record control assessments
    # Sprint 07 — audit operations. Provider-side rights are team-gated; client-side
    # rights only ever come from the client membership.
    TASK_MANAGE = "task:manage"  # create, assign, edit, cancel and close audit tasks
    TASK_WORK = "task:work"  # move one's own assigned tasks through the workflow
    CALENDAR_MANAGE = "calendar:manage"  # schedule, reschedule and cancel events
    REQUEST_MANAGE = "request:manage"  # request documents / clarifications, review answers
    REQUEST_RESPOND = "request:respond"  # answer requests, upload evidence (client)
    MESSAGE_POST = "message:post"  # write in the engagement's conversations (both sides)
    # Sprint 08 — questionnaires. Authoring templates is an organisation-level right of
    # the provider (org_admin, lead_auditor); inside an audit it is team-gated.
    QUESTIONNAIRE_MANAGE = "questionnaire:manage"  # templates; send, review, return, close
    QUESTIONNAIRE_ANSWER = "questionnaire:answer"  # fill in, upload evidence, submit (client)
    # Sprint 09 — organisational risk register. Methodologies are an organisation-level
    # right of the provider (org_admin, lead_auditor); inside an audit risk:manage is
    # team-gated. risk:approve (acceptance above the threshold) comes only from the team
    # role reviewer, never the lead auditor (as audit:review).
    RISK_MANAGE = "risk:manage"  # methodologies; register, risks, ratings, sources
    RISK_APPROVE = "risk:approve"  # approve / reject an acceptance above the threshold
    RISK_RESPOND = "risk:respond"  # owner: comment, propose treatment, progress, accept
    # Sprint 10 — client document library. document:manage and document:share are
    # organisation-level rights of the client (the library is the organisation's own);
    # document:review is the provider's, team-gated inside an audit.
    DOCUMENT_MANAGE = "document:manage"  # library: create, edit, upload versions
    DOCUMENT_SHARE = "document:share"  # share with an audit, approve a restricted share
    DOCUMENT_REVIEW = "document:review"  # review a shared version, link it as evidence
    # Sprint 11 — formal contestation of findings. finding:contest is the client
    # administrator's (a remediation owner may contest their own item, checked by the
    # service); the decision comes only from the team role reviewer, never the lead
    # auditor (as audit:review and risk:approve).
    FINDING_CONTEST = "finding:contest"  # contest a confirmed finding or match (client)
    FINDING_CONTEST_RESPOND = "finding:contest_respond"  # answer, ask for evidence
    FINDING_CONTEST_DECIDE = "finding:contest_decide"  # uphold or dismiss
    # Sprint 12 — data retention, legal hold, disposal. Organisation-level rights of the
    # provider's administrators; every deletion, policy and release takes two different
    # ones (checked by the service and the database). The client administrator reads.
    RETENTION_MANAGE = "retention:manage"  # policies, holds, review of disposal lists
    RETENTION_APPROVE = "retention:approve"  # as the second person
    RETENTION_READ = "retention:read"  # what applies to one's own organisation (client)
    # Sprint 13 — single sign-on of one's own organisation, provider or client. Putting a
    # connection into use takes two different administrators (service and database).
    SSO_MANAGE = "sso:manage"  # write, test, disable; linked identities
    SSO_APPROVE = "sso:approve"  # as the second person
    # Sprint 14 — the client's risks across audits. Organisation-level rights in client
    # organisations; the owner of a risk records progress with risk:respond.
    CLIENT_RISK_READ = "client_risk:read"
    CLIENT_RISK_MANAGE = "client_risk:manage"  # owner, plan, dates; share with an audit
    # Sprint 16 — the client's problems to fix across audits. Organisation-level rights in
    # client organisations; verifying a fix stays the audit team's (finding:review).
    CLIENT_FIX_READ = "client_fix:read"
    CLIENT_FIX_WORK = "client_fix:work"  # the owner: progress, dates, declare fixed, files
    CLIENT_FIX_MANAGE = "client_fix:manage"  # owner, plan, dates; share with an audit
    # Sprint 17 — compliance. Lists of controls belong to an organisation of either kind;
    # offering one to an audit and reading the published conclusions are the client's.
    CONTROL_LIST_MANAGE = "control_list:manage"  # import, review
    CONTROL_LIST_OFFER = "control_list:offer"  # let one audit use the client's list
    CLIENT_COMPLIANCE_READ = "client_compliance:read"
    # Sprint 18 — the client's copy of its own data. Client administrators only, with
    # their identity confirmed again; never the platform administrator or the audit firm.
    CLIENT_DATA_EXPORT = "client_data:export"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ORG_ADMIN: frozenset(Permission),
    Role.LEAD_AUDITOR: frozenset(
        {
            Permission.ORG_READ,
            Permission.MEMBERS_READ,
            Permission.AUDIT_LOG_READ,
            Permission.DASHBOARD_AUDITOR,
            Permission.AUDIT_READ,
            Permission.AUDIT_MANAGE,
            Permission.SCOPE_MANAGE,
            Permission.AUTHORIZATION_MANAGE,
            Permission.ASSET_READ,
            Permission.ASSET_MANAGE,
            Permission.ASSET_VERIFY,
            Permission.TEAM_MANAGE,
            Permission.TECHNICAL_EXECUTE,
            Permission.FINDING_REVIEW,
            Permission.TECHNICAL_STOP,
            Permission.REPORT_MANAGE,
            Permission.COMPLIANCE_ASSESS,
            Permission.TASK_MANAGE,
            Permission.TASK_WORK,
            Permission.CALENDAR_MANAGE,
            Permission.REQUEST_MANAGE,
            Permission.MESSAGE_POST,
            Permission.QUESTIONNAIRE_MANAGE,
            Permission.RISK_MANAGE,
            Permission.DOCUMENT_REVIEW,
            Permission.FINDING_CONTEST_RESPOND,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.ORG_READ,
            Permission.DASHBOARD_AUDITOR,
            Permission.AUDIT_READ,
            Permission.ASSET_READ,
            Permission.ASSET_MANAGE,
            Permission.ASSET_VERIFY,
        }
    ),
    Role.CLIENT_ADMIN: frozenset(
        {
            Permission.ORG_READ,
            Permission.MEMBERS_READ,
            Permission.MEMBERS_MANAGE,
            Permission.PERSON_DATA_MANAGE,
            Permission.AUDIT_LOG_READ,
            Permission.DASHBOARD_CLIENT,
            Permission.AUDIT_READ,
            Permission.SCOPE_APPROVE,
            Permission.AUTHORIZATION_APPROVE,
            Permission.ASSET_READ,
            Permission.ASSET_MANAGE,
            Permission.OWNERSHIP_MANAGE,
            Permission.OWNERSHIP_CONFIRM,
            Permission.AGENT_MANAGE,
            Permission.TECHNICAL_CONSENT,
            Permission.TECHNICAL_STOP,
            Permission.VULN_REMEDIATE,
            Permission.VULN_EXCEPTION_APPROVE,
            Permission.REQUEST_RESPOND,
            Permission.MESSAGE_POST,
            Permission.QUESTIONNAIRE_ANSWER,
            Permission.RISK_RESPOND,
            Permission.DOCUMENT_MANAGE,
            Permission.DOCUMENT_SHARE,
            Permission.FINDING_CONTEST,
            Permission.RETENTION_READ,
            Permission.SSO_MANAGE,
            Permission.SSO_APPROVE,
            Permission.CLIENT_RISK_READ,
            Permission.CLIENT_RISK_MANAGE,
            Permission.CLIENT_FIX_READ,
            Permission.CLIENT_FIX_WORK,
            Permission.CLIENT_FIX_MANAGE,
            Permission.CONTROL_LIST_MANAGE,
            Permission.CONTROL_LIST_OFFER,
            Permission.CLIENT_COMPLIANCE_READ,
            Permission.CLIENT_DATA_EXPORT,
        }
    ),
    Role.CLIENT_USER: frozenset(
        {
            Permission.ORG_READ,
            Permission.DASHBOARD_CLIENT,
            Permission.AUDIT_READ,
            Permission.ASSET_READ,
            # Sprint 07: client staff answer document requests and take part in the
            # engagement's conversations; they approve nothing.
            Permission.REQUEST_RESPOND,
            Permission.MESSAGE_POST,
            Permission.QUESTIONNAIRE_ANSWER,
            Permission.RISK_RESPOND,
            Permission.DOCUMENT_MANAGE,
            Permission.CLIENT_RISK_READ,
            Permission.CLIENT_FIX_READ,
            Permission.CLIENT_FIX_WORK,
            Permission.CLIENT_COMPLIANCE_READ,
        }
    ),
    Role.VIEWER: frozenset(
        {
            Permission.ORG_READ,
            Permission.AUDIT_READ,
            Permission.ASSET_READ,
            Permission.CLIENT_RISK_READ,
            Permission.CLIENT_FIX_READ,
            Permission.CLIENT_COMPLIANCE_READ,
        }
    ),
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


# Permissions that only make sense on one side of an engagement. They are checked
# against the membership in that side's organisation, so e.g. an org_admin of the
# *provider* can never approve a scope on behalf of the client, and a client can never
# mark an asset as technically verified.
PROVIDER_ONLY_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.AUDIT_MANAGE,
        Permission.SCOPE_MANAGE,
        Permission.AUTHORIZATION_MANAGE,
        Permission.ASSET_VERIFY,
        Permission.TEAM_MANAGE,
        Permission.AUDIT_REVIEW,
        Permission.TECHNICAL_EXECUTE,
        Permission.FINDING_REVIEW,
        Permission.TASK_MANAGE,
        Permission.TASK_WORK,
        Permission.CALENDAR_MANAGE,
        Permission.REQUEST_MANAGE,
        Permission.QUESTIONNAIRE_MANAGE,
        Permission.RISK_MANAGE,
        Permission.RISK_APPROVE,
        Permission.DOCUMENT_REVIEW,
        Permission.FINDING_CONTEST_RESPOND,
        Permission.FINDING_CONTEST_DECIDE,
        Permission.RETENTION_MANAGE,
        Permission.RETENTION_APPROVE,
    }
)
CLIENT_ONLY_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.SCOPE_APPROVE,
        Permission.AUTHORIZATION_APPROVE,
        Permission.OWNERSHIP_MANAGE,
        Permission.OWNERSHIP_CONFIRM,
        Permission.AGENT_MANAGE,
        Permission.TECHNICAL_CONSENT,
        Permission.VULN_REMEDIATE,
        Permission.VULN_EXCEPTION_APPROVE,
        Permission.REQUEST_RESPOND,
        Permission.QUESTIONNAIRE_ANSWER,
        Permission.RISK_RESPOND,
        Permission.DOCUMENT_MANAGE,
        Permission.DOCUMENT_SHARE,
        Permission.FINDING_CONTEST,
        Permission.RETENTION_READ,
        Permission.CLIENT_RISK_READ,
        Permission.CLIENT_RISK_MANAGE,
        Permission.CLIENT_FIX_READ,
        Permission.CLIENT_FIX_WORK,
        Permission.CLIENT_FIX_MANAGE,
        Permission.CONTROL_LIST_OFFER,
        Permission.CLIENT_COMPLIANCE_READ,
        Permission.CLIENT_DATA_EXPORT,
    }
)

# ---------------------------------------------------------------------------
# Audit team roles (Sprint 03)
# ---------------------------------------------------------------------------
#
# Provider ``org_admin`` and ``lead_auditor`` memberships manage the firm's engagements
# as in Sprint 02. Members with the organisation role ``auditor`` get engagement rights
# only through their role in an audit's team, from this explicit matrix. Team roles are
# stored server-side and assigned by someone else (nobody changes their own role), and
# they never touch client-side approvals: the four-eyes rule is unaffected.
#
# ``audit:review`` (completing an audit after review) is granted *only* by the team role
# ``reviewer`` and never to the audit's lead auditor, whatever the organisation role.
TEAM_ROLE_PERMISSIONS: dict[TeamRole, frozenset[Permission]] = {
    # Editing the audit itself and moving its status stay organisation-level management
    # rights (provider org_admin / lead_auditor roles).
    TeamRole.LEAD_AUDITOR: frozenset(
        {
            Permission.SCOPE_MANAGE,
            Permission.AUTHORIZATION_MANAGE,
            Permission.TEAM_MANAGE,
            Permission.TECHNICAL_EXECUTE,
            Permission.FINDING_REVIEW,
            Permission.TECHNICAL_STOP,
            Permission.REPORT_MANAGE,
            Permission.COMPLIANCE_ASSESS,
            Permission.TASK_MANAGE,
            Permission.TASK_WORK,
            Permission.CALENDAR_MANAGE,
            Permission.REQUEST_MANAGE,
            Permission.MESSAGE_POST,
            Permission.QUESTIONNAIRE_MANAGE,
            Permission.RISK_MANAGE,
            Permission.DOCUMENT_REVIEW,
            Permission.FINDING_CONTEST_RESPOND,
        }
    ),
    TeamRole.AUDITOR: frozenset(
        {
            Permission.SCOPE_MANAGE,
            Permission.FINDING_REVIEW,
            Permission.REPORT_MANAGE,
            Permission.COMPLIANCE_ASSESS,
            Permission.TASK_WORK,
            Permission.REQUEST_MANAGE,
            Permission.MESSAGE_POST,
            Permission.QUESTIONNAIRE_MANAGE,
            Permission.RISK_MANAGE,
            Permission.DOCUMENT_REVIEW,
            Permission.FINDING_CONTEST_RESPOND,
        }
    ),
    # Sprint 07 display name: "Compliance Auditor".
    TeamRole.COMPLIANCE_SPECIALIST: frozenset(
        {
            Permission.SCOPE_MANAGE,
            Permission.COMPLIANCE_ASSESS,
            Permission.TASK_WORK,
            Permission.REQUEST_MANAGE,
            Permission.MESSAGE_POST,
            Permission.QUESTIONNAIRE_MANAGE,
            Permission.RISK_MANAGE,
            Permission.DOCUMENT_REVIEW,
            Permission.FINDING_CONTEST_RESPOND,
        }
    ),
    # Technical verification of assets comes from the organisation role (asset:verify);
    # Sprint 04: the technical specialist runs authorized checks and triages findings.
    # Sprint 07 display name: "Technical Auditor".
    TeamRole.TECHNICAL_SPECIALIST: frozenset(
        {
            Permission.TECHNICAL_EXECUTE,
            Permission.FINDING_REVIEW,
            Permission.TECHNICAL_STOP,
            Permission.TASK_WORK,
            Permission.REQUEST_MANAGE,
            Permission.MESSAGE_POST,
        }
    ),
    TeamRole.REVIEWER: frozenset({Permission.AUDIT_REVIEW}),
    TeamRole.OBSERVER: frozenset(),
}

# Organisation roles whose engagement rights come from the audit team.
TEAM_SCOPED_ROLES: frozenset[Role] = frozenset({Role.AUDITOR})
# Organisation roles that may hold a working (non-observer) team role.
TEAM_WORKING_ROLES: frozenset[Role] = frozenset({Role.ORG_ADMIN, Role.LEAD_AUDITOR, Role.AUDITOR})
