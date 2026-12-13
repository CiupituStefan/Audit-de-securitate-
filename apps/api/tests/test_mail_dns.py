"""Sprint 06.4 (R32): SPF/DKIM/DMARC records for the sending domain. The DKIM record
is derived from the signing key, and a message signed by the application verifies
(independent implementation, dkimpy) against the generated record. Domains here are
reserved test names (RFC 2606); no real domain is used."""

from __future__ import annotations

from email.message import EmailMessage

import dkim
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import cli
from app.services import mail_dns
from app.services.dkim import sign_message


def _pem(bits: int = 2048) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _records(pem: bytes, **kw):  # type: ignore[no-untyped-def]
    base = {
        "domain": "mail.example.test",
        "selector": "ca2026",
        "dkim_private_pem": pem,
        "spf_include": ["spf.provider.example"],
        "dmarc_rua": "dmarc-reports@example.test",
    }
    return mail_dns.records(**{**base, **kw})


def test_records_and_dkim_verifies_against_generated_record() -> None:
    pem = _pem()
    spf, dkim_rec, dmarc = _records(pem)
    assert (spf.name, spf.value) == (
        "mail.example.test",
        "v=spf1 include:spf.provider.example -all",
    )
    assert dkim_rec.name == "ca2026._domainkey.mail.example.test"
    assert dmarc.name == "_dmarc.mail.example.test"
    assert "p=quarantine" in dmarc.value and "adkim=s" in dmarc.value
    # 2048-bit key: more than 255 bytes, split into several strings in the zone line.
    assert dkim_rec.zone_line().count('" "') >= 1

    msg = EmailMessage()
    msg["From"] = "no-reply@mail.example.test"
    msg["To"] = "client@example.org"
    msg["Subject"] = "Raport"
    msg.set_content("body")
    raw = sign_message(msg, selector="ca2026", domain="mail.example.test", private_key_pem=pem)

    def dns(name: bytes, timeout: int = 5) -> bytes:
        assert name.decode().rstrip(".") == dkim_rec.name
        return dkim_rec.value.encode()

    assert dkim.verify(raw, dnsfunc=dns) is True
    other = _records(_pem())[1]
    assert dkim.verify(raw, dnsfunc=lambda n, timeout=5: other.value.encode()) is False


def test_return_path_domain_gets_spf_and_bad_input_refused() -> None:
    pem = _pem()
    recs = _records(pem, return_path_domain="bounces.example.test", spf_ip=["192.0.2.10"])
    assert recs[-1].name == "bounces.example.test"
    assert recs[-1].value == "v=spf1 include:spf.provider.example ip4:192.0.2.10 -all"
    with pytest.raises(ValueError):
        _records(pem, domain="not a domain")
    with pytest.raises(ValueError):
        _records(pem, spf_include=[])
    with pytest.raises(ValueError):
        _records(pem, dmarc_policy="always")
    with pytest.raises(ValueError):
        _records(_pem(1024))


def test_check_compares_published_records(monkeypatch: pytest.MonkeyPatch) -> None:
    pem = _pem()
    expected = _records(pem)
    published = {
        expected[0].name: [expected[0].value, "google-site-verification=abc"],
        expected[1].name: [_records(_pem())[1].value],  # an old key
    }
    monkeypatch.setattr(mail_dns, "_txt", lambda name: published.get(name, []))
    states = [state for _, state, _ in mail_dns.check(expected)]
    assert states == ["ok", "different", "missing"]
    # Two SPF records are an SPF permerror (RFC 7208 3.2): reported as different.
    published[expected[0].name].append("v=spf1 -all")
    assert mail_dns.check(expected)[0][1] == "different"


def test_cli_prints_zone_lines(tmp_path, capsys) -> None:  # type: ignore[no-untyped-def]
    key = tmp_path / "dkim.pem"
    key.write_bytes(_pem())
    cli.main(
        [
            "mail-dns-records",
            "--domain", "mail.example.test",
            "--selector", "s1",
            "--dkim-key", str(key),
            "--spf-include", "spf.provider.example",
            "--dmarc-rua", "dmarc@example.test",
        ]
    )  # fmt: skip
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith('mail.example.test. 3600 IN TXT "v=spf1')
    assert out[1].startswith("s1._domainkey.mail.example.test. 3600 IN TXT")
    assert out[2].startswith('_dmarc.mail.example.test. 3600 IN TXT "v=DMARC1')
