from fastapi import APIRouter

from app.api.routes import (
    admin,
    assets,
    audit_authorizations,
    audit_scope,
    audit_team,
    audits,
    auth,
    health,
    notifications,
    organizations,
    ownership,
    users,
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
