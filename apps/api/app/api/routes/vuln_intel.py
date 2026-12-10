"""Global vulnerability intelligence (Sprint 05).

* ``/vulnerabilities`` — read-only search and details of the shared CVE data (NVD,
  CISA KEV, FIRST EPSS) for any authenticated user. Contains no tenant data.
* ``/admin/vulnerability-feeds`` and ``/admin/risk-models`` — platform administrators
  only: manual synchronisation (rate limited, audited) and versioned risk models.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, File, Query, UploadFile, status
from sqlalchemy import func, or_, select

from app.api.deps import DB, Ctx, CurrentAuth, PlatformAdmin
from app.api.ratelimit import AdminLimit
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.vuln import FeedSource
from app.db.base import utcnow
from app.models.vulnerability import (
    FeedSyncRun,
    RiskModel,
    Vulnerability,
    VulnerabilityCpeRange,
    VulnerabilityHistory,
)
from app.schemas.audits import Page
from app.schemas.vulnerabilities import (
    CpeRangeOut,
    CvssMetricOut,
    FeedRunOut,
    FeedStatusOut,
    HistoryOut,
    ManualSync,
    ManualSyncAccepted,
    RiskModelCreate,
    RiskModelOut,
    VulnerabilityDetail,
    VulnerabilitySummary,
)
from app.services.audit import record_event
from app.services.vuln import epss_import, feeds, risk_validation
from app.services.vuln.risk import validate_config
from app.services.vuln.workflow import active_model

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerability-intelligence"])
admin_router = APIRouter(prefix="/admin", tags=["vulnerability-admin"], dependencies=[AdminLimit])

CPE_RANGES_SHOWN = 200
SORTS: dict[str, Any] = {
    "cvss": Vulnerability.cvss_base_score.desc().nulls_last(),
    "epss": Vulnerability.epss_score.desc().nulls_last(),
    "published": Vulnerability.published_at.desc().nulls_last(),
    "modified": Vulnerability.nvd_last_modified.desc().nulls_last(),
    "kev_added": Vulnerability.kev_date_added.desc().nulls_last(),
}


def feed_statuses(db: DB) -> list[FeedStatusOut]:
    stale = active_model(db).config.get("stale_feed_days", {})
    enabled = get_settings().vuln_feeds_enabled
    out = []
    for s in feeds.feed_status(db, stale):
        last = s["last_run"]
        out.append(
            FeedStatusOut(
                source=s["source"],
                freshness=s["freshness"],
                last_success_at=s["last_success_at"],
                dataset_version=s["dataset_version"],
                last_run_status=last.status if last else None,
                last_run_at=last.started_at if last else None,
                last_error_code=last.error_code if last else None,
                scheduled_sync_enabled=enabled,
            )
        )
    return out


@router.get("", response_model=Page[VulnerabilitySummary])
def search(
    auth: CurrentAuth,
    db: DB,
    q: Annotated[str | None, Query(max_length=100)] = None,
    kev: bool | None = None,
    min_cvss: Annotated[float | None, Query(ge=0, le=10)] = None,
    cvss_known: bool | None = None,
    min_epss: Annotated[float | None, Query(ge=0, le=1)] = None,
    nvd_status: Annotated[str | None, Query(max_length=40)] = None,
    sort: Literal["cvss", "epss", "published", "modified", "kev_added"] = "modified",
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> Page[VulnerabilitySummary]:
    stmt = select(Vulnerability)
    if q and q.strip():
        text = q.strip()
        pattern = f"%{text.replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(
                Vulnerability.cve_id.ilike(pattern, escape="\\"),
                Vulnerability.description.ilike(pattern, escape="\\"),
            )
        )
    if kev is not None:
        stmt = stmt.where(Vulnerability.kev_listed.is_(kev))
    if min_cvss is not None:
        stmt = stmt.where(Vulnerability.cvss_base_score >= min_cvss)
    if cvss_known is not None:
        stmt = stmt.where(
            Vulnerability.cvss_base_score.is_not(None)
            if cvss_known
            else Vulnerability.cvss_base_score.is_(None)
        )
    if min_epss is not None:
        stmt = stmt.where(Vulnerability.epss_score >= min_epss)
    if nvd_status:
        stmt = stmt.where(Vulnerability.nvd_status == nvd_status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(SORTS[sort], Vulnerability.cve_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return Page[VulnerabilitySummary](
        items=[VulnerabilitySummary.model_validate(v) for v in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/sync/status", response_model=list[FeedStatusOut])
def sync_status(auth: CurrentAuth, db: DB) -> list[FeedStatusOut]:
    """Freshness of each source, so that users never mistake stale data for current."""
    return feed_statuses(db)


@router.get("/risk-model/validation")
def risk_model_validation(auth: CurrentAuth, db: DB) -> dict[str, Any]:
    """Methodological validation (Sprint 05.1): the versioned scenario set re-run against
    the stored risk models (v1 and v2 and any later version). Global methodology data —
    no tenant data. Not a statistical calibration."""
    del auth
    models = list(db.scalars(select(RiskModel).order_by(RiskModel.version)))
    return risk_validation.run(models)


@router.get("/{cve_id}", response_model=VulnerabilityDetail)
def details(cve_id: str, auth: CurrentAuth, db: DB) -> VulnerabilityDetail:
    vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve_id.upper()))
    if vuln is None:
        raise not_found()
    ranges = db.scalars(
        select(VulnerabilityCpeRange)
        .where(VulnerabilityCpeRange.vulnerability_id == vuln.id)
        .order_by(VulnerabilityCpeRange.position)
        .limit(CPE_RANGES_SHOWN)
    ).all()
    total_ranges = (
        db.scalar(select(func.count()).where(VulnerabilityCpeRange.vulnerability_id == vuln.id))
        or 0
    )
    history = db.scalars(
        select(VulnerabilityHistory)
        .where(VulnerabilityHistory.vulnerability_id == vuln.id)
        .order_by(VulnerabilityHistory.at.desc())
        .limit(100)
    ).all()
    base = VulnerabilitySummary.model_validate(vuln).model_dump()
    return VulnerabilityDetail(
        **base,
        nvd_source_identifier=vuln.nvd_source_identifier,
        cwes=vuln.cwes,
        references=vuln.references[:200],
        kev_required_action=vuln.kev_required_action,
        kev_notes=vuln.kev_notes,
        kev_catalog_version=vuln.kev_catalog_version,
        epss_model_version=vuln.epss_model_version,
        nvd_raw_sha256=vuln.nvd_raw_sha256,
        nvd_imported_at=vuln.nvd_imported_at,
        has_nvd_record=vuln.nvd_raw is not None,
        metrics=[CvssMetricOut.model_validate(m) for m in vuln.metrics],
        cpe_ranges=[CpeRangeOut.model_validate(r) for r in ranges],
        cpe_ranges_total=total_ranges,
        history=[HistoryOut.model_validate(h) for h in history],
    )


# ---------------------------------------------------------------------------
# Platform administration
# ---------------------------------------------------------------------------


@admin_router.get("/vulnerability-feeds/runs", response_model=Page[FeedRunOut])
def list_runs(
    auth: PlatformAdmin,
    db: DB,
    source: FeedSource | None = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> Page[FeedRunOut]:
    stmt = select(FeedSyncRun)
    if source is not None:
        stmt = stmt.where(FeedSyncRun.source == source)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(FeedSyncRun.started_at.desc()).offset((page - 1) * page_size).limit(page_size)
    )
    return Page[FeedRunOut](
        items=[FeedRunOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@admin_router.post(
    "/vulnerability-feeds/sync",
    response_model=ManualSyncAccepted,
    status_code=status.HTTP_202_ACCEPTED,
)
def manual_sync(body: ManualSync, auth: PlatformAdmin, db: DB, ctx: Ctx) -> ManualSyncAccepted:
    params: dict[str, str] = {}
    if body.source == FeedSource.NVD:
        mode = body.mode or "incremental"
        if mode not in ("incremental", "cve", "product", "backfill"):
            raise AppError("vuln.invalid_sync_mode", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if mode == "cve" and not body.cve_id:
            raise AppError("vuln.invalid_sync_mode", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if mode == "product" and not body.virtual_match:
            raise AppError("vuln.invalid_sync_mode", status.HTTP_422_UNPROCESSABLE_CONTENT)
        params["mode"] = mode
        if body.cve_id:
            params["cve_id"] = body.cve_id
        if body.virtual_match:
            params["virtual_match"] = body.virtual_match
    running = db.scalar(
        select(FeedSyncRun.id).where(
            FeedSyncRun.source == body.source, FeedSyncRun.status == "running"
        )
    )
    if running is not None:
        raise AppError("vuln.sync_running", status.HTTP_409_CONFLICT)
    record_event(
        db,
        action="vuln.feed_sync_requested",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="feed",
        target_id=body.source.value,
        details=params,
        commit=True,
    )
    from app.worker import vuln_manual_sync

    vuln_manual_sync.delay(body.source.value, params, str(auth.user.id))
    return ManualSyncAccepted(source=body.source, status="queued")


@admin_router.post(
    "/vulnerability-feeds/epss/import",
    response_model=FeedRunOut,
    status_code=status.HTTP_201_CREATED,
)
async def import_epss_file(
    auth: PlatformAdmin, db: DB, ctx: Ctx, file: UploadFile = File(...)
) -> FeedSyncRun:
    """Offline import of a FIRST EPSS daily file (``.csv`` / ``.csv.gz``), platform
    administrators only. The whole file is validated first; a refused file writes no
    score, is recorded as a failed run and answers 422 with the reason."""
    raw = await file.read(epss_import.MAX_FILE_BYTES + 1)
    name = (file.filename or "epss.csv")[:200]
    try:
        run = epss_import.import_epss(db, raw, name, auth.user.id)
    except feeds.FileImportError as exc:
        record_event(
            db,
            action="vuln.epss_import",
            outcome="failure",
            ctx=ctx,
            actor_user_id=auth.user.id,
            actor_email=auth.user.email,
            target_type="feed",
            target_id=FeedSource.FIRST_EPSS.value,
            details={"file": name, "bytes": len(raw), "error": exc.code},
            commit=True,
        )
        raise AppError(
            "vuln.epss_import_refused", status.HTTP_422_UNPROCESSABLE_CONTENT, reason=exc.code
        ) from None
    except feeds.SyncAlreadyRunningError:
        raise AppError("vuln.sync_running", status.HTTP_409_CONFLICT) from None
    record_event(
        db,
        action="vuln.epss_import",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="feed_sync_run",
        target_id=run.id,
        details={k: run.params.get(k) for k in ("file", "sha256", "score_date", "rows")},
        commit=True,
    )
    return run


@admin_router.get("/risk-models", response_model=list[RiskModelOut])
def list_models(auth: PlatformAdmin, db: DB) -> list[RiskModel]:
    return list(db.scalars(select(RiskModel).order_by(RiskModel.version.desc())))


@admin_router.post("/risk-models", response_model=RiskModelOut, status_code=status.HTTP_201_CREATED)
def create_model(body: RiskModelCreate, auth: PlatformAdmin, db: DB, ctx: Ctx) -> RiskModel:
    """A new, inactive version. Existing versions are immutable (past assessments keep
    pointing at the exact configuration they used)."""
    errors = validate_config(body.config)
    if errors:
        raise AppError(
            "vuln.invalid_risk_model",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            errors=", ".join(errors),
        )
    version = (db.scalar(select(func.max(RiskModel.version))) or 0) + 1
    model = RiskModel(
        version=version,
        name=body.name,
        config=body.config,
        rationale=body.rationale,
        is_active=False,
        created_by_user_id=auth.user.id,
    )
    db.add(model)
    db.flush()
    record_event(
        db,
        action="vuln.risk_model_created",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="risk_model",
        target_id=model.id,
        details={"version": version},
    )
    db.commit()
    db.refresh(model)
    return model


@admin_router.post("/risk-models/{version}/activate", response_model=RiskModelOut)
def activate_model(version: int, auth: PlatformAdmin, db: DB, ctx: Ctx) -> RiskModel:
    model = db.scalar(select(RiskModel).where(RiskModel.version == version))
    if model is None:
        raise not_found()
    previous = db.scalar(select(RiskModel).where(RiskModel.is_active.is_(True)))
    if previous is not None and previous.id != model.id:
        previous.is_active = False
        db.flush()
    model.is_active = True
    model.activated_at = utcnow()
    record_event(
        db,
        action="vuln.risk_model_activated",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="risk_model",
        target_id=model.id,
        details={"version": version, "previous": previous.version if previous else None},
    )
    db.commit()
    db.refresh(model)
    return model
