from fastapi import APIRouter

from app.api.frozen import FrozenWhenEnded
from app.api.routes import (
    account,
    admin,
    agent_api,
    asset_software,
    assets,
    audit_authorizations,
    audit_scope,
    audit_team,
    audits,
    auth,
    client_fixes,
    client_risks,
    compliance,
    contestations,
    control_lists,
    conversations,
    dashboards,
    data_export,
    email_events,
    health,
    library,
    notifications,
    operations,
    organizations,
    ownership,
    people,
    platform_admins,
    questionnaires,
    reports,
    retention,
    risks,
    security,
    signing,
    sso,
    technical,
    user_keys,
    users,
    vuln_intel,
    vulnerabilities,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(security.router)
api_router.include_router(auth.router)
api_router.include_router(sso.auth_router)
api_router.include_router(user_keys.auth_router)
api_router.include_router(users.router)
api_router.include_router(account.link_router)
api_router.include_router(account.me_router)
api_router.include_router(user_keys.me_router)
api_router.include_router(people.me_router)
api_router.include_router(people.org_router)
api_router.include_router(people.admin_router)
api_router.include_router(organizations.router)
api_router.include_router(admin.router)
api_router.include_router(platform_admins.router)
api_router.include_router(audits.router, dependencies=[FrozenWhenEnded])
api_router.include_router(audit_scope.router, dependencies=[FrozenWhenEnded])
api_router.include_router(audit_authorizations.router, dependencies=[FrozenWhenEnded])
api_router.include_router(audit_team.router, dependencies=[FrozenWhenEnded])
api_router.include_router(operations.router, dependencies=[FrozenWhenEnded])
api_router.include_router(operations.global_router)
api_router.include_router(conversations.router, dependencies=[FrozenWhenEnded])
api_router.include_router(questionnaires.template_router)
api_router.include_router(questionnaires.router, dependencies=[FrozenWhenEnded])
api_router.include_router(risks.methodology_router)
api_router.include_router(risks.router, dependencies=[FrozenWhenEnded])
api_router.include_router(client_fixes.router)
api_router.include_router(client_fixes.audit_router, dependencies=[FrozenWhenEnded])
api_router.include_router(client_risks.router)
api_router.include_router(client_risks.audit_router, dependencies=[FrozenWhenEnded])
api_router.include_router(library.library_router)
api_router.include_router(library.router, dependencies=[FrozenWhenEnded])
api_router.include_router(contestations.router, dependencies=[FrozenWhenEnded])
api_router.include_router(retention.router)
api_router.include_router(sso.router)
api_router.include_router(dashboards.router)
api_router.include_router(assets.router)
api_router.include_router(ownership.router)
api_router.include_router(notifications.router)
api_router.include_router(technical.router, dependencies=[FrozenWhenEnded])
api_router.include_router(technical.admin_router)
api_router.include_router(agent_api.router)
api_router.include_router(vuln_intel.router)
api_router.include_router(vuln_intel.admin_router)
api_router.include_router(asset_software.router)
api_router.include_router(vulnerabilities.router, dependencies=[FrozenWhenEnded])
api_router.include_router(vulnerabilities.org_router)
api_router.include_router(compliance.router, dependencies=[FrozenWhenEnded])
api_router.include_router(control_lists.router)
api_router.include_router(control_lists.audit_router, dependencies=[FrozenWhenEnded])
api_router.include_router(data_export.router)
api_router.include_router(reports.global_router)
api_router.include_router(reports.router, dependencies=[FrozenWhenEnded])
api_router.include_router(signing.router)
api_router.include_router(signing.admin_router)
api_router.include_router(email_events.router)
api_router.include_router(email_events.admin_router)
