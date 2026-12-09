from fastapi import APIRouter

from app.api.routes import (
    assets,
    audit_authorizations,
    audit_scope,
    audits,
    auth,
    health,
    organizations,
    users,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(organizations.router)
api_router.include_router(audits.router)
api_router.include_router(audit_scope.router)
api_router.include_router(audit_authorizations.router)
api_router.include_router(assets.router)
