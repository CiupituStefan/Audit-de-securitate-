"""Sprint 06.2 §4: EU trusted lists.

* The real LOTL (sequence 399) and Romanian list (sequence 86), recorded on
  2026-12-11, verified offline against the certificates pinned from the Official
  Journal (C/2026/1944): the whole chain of trust, with no network.
* Synthetic lists signed with throw-away keys: acceptance, versions kept, tampering,
  wrong signer, signer not announced by the LOTL, expiry, rollback, same sequence with
  other content, unchanged downloads, refused lists recorded and audited.
* Qualified status of a service at a moment, from its status history.
"""

from __future__ import annotations

import gzip
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditEvent, TrustedListService, TrustedListSnapshot
from app.services.trust import sync as tl_sync
from app.services.trust import tsl
from app.services.trust.anchors import LotlAnchors, load_anchors, pinned_anchors
from tests import tsl_builder as tb

FIXTURES = Path(__file__).parent / "fixtures" / "trust"
RECORDED = datetime(2026, 12, 11, 20, 0, tzinfo=UTC)


def _fixture(name: str) -> bytes:
    return gzip.decompress((FIXTURES / name).read_bytes())


# --------------------------------------------------------------------------- real lists


def test_pinned_anchors_match_the_official_journal_digests() -> None:
    a = pinned_anchors()
    assert a.provenance["eli"] == "http://data.europa.eu/eli/C/2026/1944/oj"
    assert len(a.certificates) == 6
    assert "e0a620fbb6747362bb933ac44169d676a553444716cf5f31605f12a22b8396b1" in a.certificates


def test_changed_anchor_file_is_refused(tmp_path: Path) -> None:
    src = Path(tl_sync.__file__).with_name("anchors")
    for f in src.iterdir():
        (tmp_path / f.name).write_bytes(f.read_bytes())
    der = bytearray((tmp_path / "lotl-signer-1.der").read_bytes())
    der[-1] ^= 1
    (tmp_path / "lotl-signer-1.der").write_bytes(bytes(der))
    with pytest.raises(Exception, match="digest"):
        load_anchors(tmp_path)


def test_real_lotl_and_romanian_list_verify_offline(db: Session) -> None:
    report = tl_sync.sync(
        db,
        territories=["RO"],
        now=RECORDED,
        lotl_raw=_fixture("eu-lotl-399.xml.gz"),
        list_raw={"RO": _fixture("ro-tl-86.xml.gz")},
    )
    assert report.ok, report.as_dict()
    assert report.lotl["sequence_number"] == 399
    ro = report.lists["RO"]
    assert ro["status"] == "ACCEPTED" and ro["sequence_number"] == 86 and ro["services"] > 100
    lotl = db.get(TrustedListSnapshot, report.lotl["snapshot_id"])
    assert lotl is not None and lotl.verified_with.startswith("oj:http://data.europa.eu/eli/")
    assert lotl.signer_sha256 in pinned_anchors().certificates
    snap = db.get(TrustedListSnapshot, ro["snapshot_id"])
    assert snap is not None and snap.parent_id == lotl.id
    assert gzip.decompress(snap.content or b"") == _fixture("ro-tl-86.xml.gz")
    # Remote qualified signature services that the Romanian list grants (service type,
    # not provider name): certSIGN, Trans Sped (two CAs), STS, Simplifi.
    remote = db.scalars(
        select(TrustedListService).where(
            TrustedListService.snapshot_id == snap.id,
            TrustedListService.service_type == tsl.REMOTE_QSCD,
            TrustedListService.status == tsl.GRANTED,
        )
    ).all()
    assert {s.tsp_name for s in remote} >= {"CERTSIGN S.A.", "Trans Sped S.A."}
    # DigiSign has CA/QC services but no remote QSCD management service.
    digisign = db.scalars(
        select(TrustedListService).where(
            TrustedListService.snapshot_id == snap.id,
            TrustedListService.tsp_name.ilike("%digisign%"),
        )
    ).all()
    assert digisign and all(s.service_type != tsl.REMOTE_QSCD for s in digisign)
    assert any(s.service_type == tsl.CA_QC for s in digisign)


def test_real_romanian_list_with_the_wrong_signers_is_refused() -> None:
    with pytest.raises(tsl.TrustListError) as exc:
        tsl.verify_list(_fixture("ro-tl-86.xml.gz"), pinned_anchors().certificates)
    assert exc.value.code == "signer_not_allowed"


def test_real_list_modified_is_refused() -> None:
    raw = _fixture("ro-tl-86.xml.gz").replace(b"granted", b"grantee", 1)
    lotl = tsl.verify_list(_fixture("eu-lotl-399.xml.gz"), pinned_anchors().certificates)
    ro = next(p for p in tsl.scheme_info(lotl.root).pointers if p.territory == "RO")
    with pytest.raises(tsl.TrustListError) as exc:
        tsl.verify_list(raw, ro.certificates)
    assert exc.value.code == "signature_invalid"


def test_real_lists_expired_on_the_check_date_are_refused(db: Session) -> None:
    report = tl_sync.sync(
        db,
        territories=["RO"],
        now=datetime(2027, 6, 1, tzinfo=UTC),  # after the LOTL's NextUpdate
        lotl_raw=_fixture("eu-lotl-399.xml.gz"),
        list_raw={"RO": _fixture("ro-tl-86.xml.gz")},
    )
    assert report.lotl["status"] == "REJECTED" and report.lotl["reason"].startswith("expired")
    assert report.lists["RO"]["status"] == "NOT_EXECUTED"


# --------------------------------------------------------------------------- synthetic


class World:
    """An LOTL signer pinned as the OJ anchor and a national list signer it announces."""

    def __init__(self) -> None:
        self.oj = tb.make_signer("OJ-published LOTL signer (test)")
        self.ro = tb.make_signer("RO scheme operator (test)")
        self.anchors = LotlAnchors(
            certificates={tsl.cert_sha256(self.oj.der): self.oj.der},
            provenance={"eli": "test-oj"},
        )
        self.now = datetime.now(UTC)
        self.ca = tb.make_signer("Qualified CA (test)")

    def lotl(self, seq: int = 10, announced: list[bytes] | None = None, **kw: object) -> bytes:
        root = tb.build_list(
            territory="EU",
            sequence=seq,
            issued=self.now - timedelta(days=1),
            next_update=kw.pop("next_update", self.now + timedelta(days=90)),  # type: ignore[arg-type]
            tsl_type=tb.LOTL_TYPE,
            pointers=[("RO", "https://tl.test/ro.xml", announced or [self.ro.der])],
        )
        return tb.sign(root, kw.pop("signer", self.oj))  # type: ignore[arg-type]

    def tl(self, seq: int = 50, signer: tb.Signer | None = None, **kw: object) -> bytes:
        services = kw.pop(
            "services",
            [
                (
                    "Test QTSP",
                    [
                        tb.Service(
                            name="Test Qualified CA",
                            type=tsl.CA_QC,
                            status="granted",
                            since=self.now - timedelta(days=100),
                            cert_der=self.ca.der,
                            additional=[tsl.FOR_ESIGNATURES],
                        ),
                        tb.Service(
                            name="Test remote QSCD",
                            type=tsl.REMOTE_QSCD,
                            status="granted",
                            since=self.now - timedelta(days=10),
                        ),
                    ],
                )
            ],
        )
        root = tb.build_list(
            territory=str(kw.pop("territory", "RO")),
            sequence=seq,
            issued=self.now - timedelta(hours=2),
            next_update=kw.pop("next_update", self.now + timedelta(days=90)),  # type: ignore[arg-type]
            tsl_type=tb.TL_TYPE,
            services=services,  # type: ignore[arg-type]
        )
        return tb.sign(root, signer or self.ro)


@pytest.fixture
def world() -> World:
    return World()


def _run(db: Session, w: World, lotl: bytes, tl: bytes) -> tl_sync.SyncReport:
    return tl_sync.sync(
        db, territories=["RO"], anchors=w.anchors, lotl_raw=lotl, list_raw={"RO": tl}
    )


def test_synthetic_lists_accepted_and_versioned(db: Session, world: World) -> None:
    r1 = _run(db, world, world.lotl(10), world.tl(50))
    assert r1.ok and r1.lists["RO"]["services"] == 2
    # Same bytes again: not stored twice.
    r2 = _run(db, world, world.lotl(10), world.tl(50))
    assert r2.lotl["status"] == "UNCHANGED"
    # A new version is kept next to the old one.
    r3 = _run(db, world, world.lotl(11), world.tl(51))
    assert r3.lotl["status"] == "ACCEPTED" and r3.lists["RO"]["status"] == "ACCEPTED"
    seqs = db.scalars(
        select(TrustedListSnapshot.sequence_number).where(
            TrustedListSnapshot.kind == "TL", TrustedListSnapshot.status == "ACCEPTED"
        )
    ).all()
    assert sorted(seqs) == [50, 51]
    db.flush()
    events = db.scalars(select(AuditEvent).where(AuditEvent.action == "trust.list_sync")).all()
    assert len([e for e in events if e.outcome == "success"]) == 4


def test_lotl_signed_by_a_key_not_in_the_official_journal(db: Session, world: World) -> None:
    rogue = tb.make_signer("rogue")
    r = _run(db, world, world.lotl(signer=rogue), world.tl())
    assert r.lotl["status"] == "REJECTED" and r.lotl["reason"] == "signer_not_allowed"
    row = db.get(TrustedListSnapshot, r.lotl["snapshot_id"])
    assert row is not None and row.content is None
    db.flush()
    failed = db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "trust.list_sync", AuditEvent.outcome == "failure"
        )
    ).all()
    assert failed


def test_national_list_signer_not_announced_by_the_lotl(db: Session, world: World) -> None:
    other = tb.make_signer("not announced")
    r = _run(db, world, world.lotl(), world.tl(signer=other))
    assert r.lotl["status"] == "ACCEPTED"
    assert r.lists["RO"]["status"] == "REJECTED" and r.lists["RO"]["reason"] == "signer_not_allowed"


def test_tampered_national_list(db: Session, world: World) -> None:
    raw = world.tl().replace(b"granted", b"withdrawn", 1)
    r = _run(db, world, world.lotl(), raw)
    assert r.lists["RO"]["reason"].startswith("signature_invalid")


def test_expired_and_rollback_and_same_sequence(db: Session, world: World) -> None:
    expired = world.tl(next_update=world.now - timedelta(minutes=1))
    assert _run(db, world, world.lotl(), expired).lists["RO"]["reason"].startswith("expired")
    assert _run(db, world, world.lotl(), world.tl(60)).ok
    rollback = _run(db, world, world.lotl(), world.tl(59))
    assert rollback.lists["RO"]["reason"].startswith("rollback")
    # Same sequence number, other content: refused (a list cannot be silently replaced).
    other = world.tl(
        60,
        services=[
            (
                "Test QTSP",
                [tb.Service("X", tsl.CA_QC, "withdrawn", world.now - timedelta(days=1))],
            )
        ],
    )
    assert (
        _run(db, world, world.lotl(), other).lists["RO"]["reason"]
        == "same_sequence_different_content"
    )


def test_wrong_territory_and_no_next_update(db: Session, world: World) -> None:
    assert (
        _run(db, world, world.lotl(), world.tl(territory="BG"))
        .lists["RO"]["reason"]
        .startswith("wrong_territory")
    )
    closed = world.tl(next_update=None)
    assert _run(db, world, world.lotl(), closed).lists["RO"]["reason"] == "no_next_update"


def test_unsigned_and_malformed_lists(db: Session, world: World) -> None:
    root = tb.build_list(
        territory="RO",
        sequence=1,
        issued=world.now,
        next_update=world.now + timedelta(days=1),
        tsl_type=tb.TL_TYPE,
    )
    from lxml import etree

    unsigned = etree.tostring(root)
    assert (
        _run(db, world, world.lotl(), unsigned).lists["RO"]["reason"].startswith("signature_count")
    )
    assert _run(db, world, world.lotl(), b"<x>").lists["RO"]["reason"].startswith("malformed")
    # An external entity is never resolved.
    xxe = (
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        b'<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">&e;'
        b"</TrustServiceStatusList>"
    )
    reason = _run(db, world, world.lotl(), xxe).lists["RO"]["reason"]
    assert "root:" not in reason


def test_snapshots_are_append_only(db: Session, world: World) -> None:
    r = _run(db, world, world.lotl(), world.tl())
    for sql in (
        "UPDATE trusted_list_snapshots SET status = 'REJECTED' WHERE id = :id",
        "DELETE FROM trusted_list_snapshots WHERE id = :id",
        "UPDATE trusted_list_services SET status = 'x' WHERE snapshot_id = :id",
    ):
        with pytest.raises(Exception, match=r"append-only|permission denied"), db.begin_nested():
            db.execute(text(sql), {"id": r.lists["RO"]["snapshot_id"]})


def test_download_is_https_only_and_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(tsl.TrustListError) as exc:
        tl_sync.fetch("http://example.test/list.xml")
    assert exc.value.code == "not_https"
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "trust_max_list_bytes", 2048)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=b"x" * 5000))
    with pytest.raises(tsl.TrustListError) as exc:
        tl_sync.fetch("https://example.test/list.xml", transport=transport)
    assert exc.value.code == "too_large"
    redirect = httpx.MockTransport(
        lambda req: httpx.Response(302, headers={"location": "https://evil.test/"})
    )
    with pytest.raises(tsl.TrustListError) as exc:
        tl_sync.fetch("https://example.test/list.xml", transport=redirect)
    assert exc.value.code == "http_status"


def test_download_uses_only_the_configured_egress_proxy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Sprint 06.3: process-wide proxy variables are ignored; the lists go through
    CA_TRUST_PROXY_URL (and its CA bundle) only."""
    import ssl

    from app.core.config import get_settings

    seen: dict[str, object] = {}
    real_client = httpx.Client

    def spy(**kwargs: object) -> httpx.Client:
        seen.update(kwargs)
        kwargs["proxy"] = None  # recorded above; the mock answers in its place
        kwargs["transport"] = httpx.MockTransport(lambda req: httpx.Response(200, content=b"ok"))
        return real_client(**kwargs)  # type: ignore[arg-type]

    monkeypatch.setenv("HTTPS_PROXY", "http://env-proxy.invalid:1")
    monkeypatch.setattr(tl_sync.httpx, "Client", spy)
    assert tl_sync.fetch("https://example.test/list.xml") == b"ok"
    assert seen["trust_env"] is False and seen["proxy"] is None and seen["verify"] is True

    ca = tmp_path / "ca.pem"
    ca.write_text(_self_signed_pem())
    monkeypatch.setattr(get_settings(), "trust_proxy_url", "http://egress-proxy:3128")
    monkeypatch.setattr(get_settings(), "trust_ca_bundle", str(ca))
    tl_sync.fetch("https://example.test/list.xml")
    assert seen["proxy"] == "http://egress-proxy:3128"
    assert isinstance(seen["verify"], ssl.SSLContext)


def _self_signed_pem() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test egress CA")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_proxy_setting_must_be_an_http_url() -> None:
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError):
        Settings(trust_proxy_url="socks5://x:1")


def test_sync_downloads_through_the_transport(db: Session, world: World) -> None:
    from app.core.config import get_settings

    lotl, tl = world.lotl(), world.tl()

    def handler(req: httpx.Request) -> httpx.Response:
        if str(req.url) == get_settings().trust_lotl_url:
            return httpx.Response(200, content=lotl)
        if str(req.url) == "https://tl.test/ro.xml":
            return httpx.Response(200, content=tl)
        return httpx.Response(404)

    r = tl_sync.sync(
        db, territories=["RO"], anchors=world.anchors, transport=httpx.MockTransport(handler)
    )
    assert r.ok, r.as_dict()


# --------------------------------------------------------------------------- status history


def _service(status: str, since: datetime, history: list[tuple[str, datetime]]) -> dict:  # type: ignore[type-arg]
    return {
        "service_type": tsl.CA_QC,
        "status": tsl.STATUS + status,
        "status_from": since.isoformat(),
        "additional": [tsl.FOR_ESIGNATURES],
        "qualifiers": [],
        "history": [
            {
                "type": tsl.CA_QC,
                "status": tsl.STATUS + s,
                "from": d.isoformat(),
                "extensions": {"additional": [tsl.FOR_ESIGNATURES], "qualifiers": []},
            }
            for s, d in history
        ],
    }


def test_qualified_status_follows_the_history() -> None:
    t0 = datetime(2020, 1, 1, tzinfo=UTC)
    svc = _service("withdrawn", t0 + timedelta(days=400), [("granted", t0)])
    assert tsl.qualified_status_at(svc, t0 + timedelta(days=10))["qualified"] is True
    late = tsl.qualified_status_at(svc, t0 + timedelta(days=500))
    assert late["qualified"] is False and late["reason"] == "status_not_granted"
    assert tsl.qualified_status_at(svc, t0 - timedelta(days=1))["reason"] == "no_status_at_moment"


def test_service_for_seals_only_is_not_qualified_for_signatures() -> None:
    svc = _service("granted", datetime(2020, 1, 1, tzinfo=UTC), [])
    svc["additional"] = [tsl.FOR_ESEALS]
    out = tsl.qualified_status_at(svc, datetime(2021, 1, 1, tzinfo=UTC))
    assert out["qualified"] is False and out["reason"] == "not_for_esignatures"


def test_other_service_types_are_never_qualified_ca() -> None:
    svc = _service("granted", datetime(2020, 1, 1, tzinfo=UTC), [])
    svc["service_type"] = tsl.QTST
    out = tsl.qualified_status_at(svc, datetime(2021, 1, 1, tzinfo=UTC))
    assert out["qualified"] is False and out["reason"] == "not_ca_qc"
