from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.routes.auth import user_out
from app.schemas.auth import UserOut, UserUpdateRequest
from app.services.audit import record_event

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserOut)
def get_me(auth: CurrentAuth) -> UserOut:
    return user_out(auth.user)


@router.patch("/me", response_model=UserOut)
def update_me(body: UserUpdateRequest, auth: CurrentAuth, db: DB, ctx: Ctx) -> UserOut:
    changes = body.model_dump(exclude_none=True)
    for field, value in changes.items():
        setattr(auth.user, field, value)
    if changes:
        record_event(
            db,
            action="user.profile_update",
            outcome="success",
            ctx=ctx,
            actor_user_id=auth.user.id,
            actor_email=auth.user.email,
            target_type="user",
            target_id=auth.user.id,
            details={"fields": sorted(changes)},
        )
        db.commit()
    return user_out(auth.user)
