from fastapi import APIRouter

from app.api.routes import (
    admin,
    agent_api,
    asset_software,
    assets,
    audit_authorizations,
    audit_scope,
    audit_team,
    audits,
    auth,
    compliance,
    email_events,
    health,
    notifications,
    organizations,
    ownership,
    reports,
    signing,
    technical,
    users,
    vuln_intel,
    vulnerabilities,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(organizations.router)
api_router.include_router(admin.router)
api_router.include_router(audits.router)
api_router.include_router(audit_scope.router)
api_router.include_router(audit_authorizations.router)
api_router.include_router(audit_team.router)
api_router.include_router(assets.router)
api_router.include_router(ownership.router)
api_router.include_router(notifications.router)
api_router.include_router(technical.router)
api_router.include_router(technical.admin_router)
api_router.include_router(agent_api.router)
api_router.include_router(vuln_intel.router)
api_router.include_router(vuln_intel.admin_router)
api_router.include_router(asset_software.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(vulnerabilities.org_router)
api_router.include_router(compliance.router)
api_router.include_router(reports.global_router)
api_router.include_router(reports.router)
api_router.include_router(signing.router)
api_router.include_router(signing.admin_router)
api_router.include_router(email_events.router)
api_router.include_router(email_events.admin_router)
