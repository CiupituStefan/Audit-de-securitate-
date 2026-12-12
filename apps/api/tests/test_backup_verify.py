"""Sprint 06.2 (R8): after a restore every stored object is read back and compared
with the SHA-256 recorded in the database; signed reports are never "repaired"."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import ReportSignature
from app.services import backup_verify
from app.services.storage import get_document_store
from tests.test_reports import (  # noqa: F401
    Rep,
    act,
    approved,
    cloud,
    confirm,
    eng,
    privileged,
    rep,
    sandbox,
)


def _published(rep: Rep) -> tuple[str, str]:
    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(f"{rep.base}/{rid}/versions/{vid}/signature", json=confirm(rep, rid, vid))
    assert act(rep, rep.e.lead, rid, vid, "publish").json()["status"] == "PUBLISHED"
    return rid, vid


def test_restored_objects_match_and_tampering_is_found(
    rep: Rep,
    sandbox: Any,
    db: Session,  # noqa: F811
) -> None:
    _, vid = _published(rep)
    db.flush()
    store = get_document_store()
    result = backup_verify.verify(db, store, expected_revision=None)
    assert result.ok, result.as_dict()
    sources = result.as_dict()["sources"]
    assert sources["signed_reports"]["ok"] >= 1 and sources["report_pdf"]["ok"] >= 1
    # Wrong schema revision: not a valid restore of this release.
    assert not backup_verify.verify(db, store, expected_revision="0001").ok

    sig = db.scalar(select(ReportSignature).where(ReportSignature.version_id == vid))
    assert sig is not None and sig.signed_document_key
    path = Path(get_settings().storage_local_dir) / sig.signed_document_key
    original = path.read_bytes()
    try:
        tampered = bytearray(original)
        tampered[-3] ^= 0x01
        path.write_bytes(bytes(tampered))
        bad = backup_verify.verify(db, store, expected_revision=None).as_dict()
        assert bad["ok"] is False
        assert any(
            sig.signed_document_key in m for m in bad["sources"]["signed_reports"]["mismatch"]
        )
        path.unlink()
        gone = backup_verify.verify(db, store, expected_revision=None).as_dict()
        assert sig.signed_document_key in gone["sources"]["signed_reports"]["missing_protected"]
    finally:
        path.write_bytes(original)
