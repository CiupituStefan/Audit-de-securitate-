"""Helpers of the ACME client container (Sprint 06.4, R36), cryptography only:

  certtool.py placeholder DIR   self-signed P-256 certificate (2 days) so that the edge
                                can start before the first issuance
  certtool.py not-after FILE    the certificate's expiry (ISO 8601), for the log
"""

import datetime
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def placeholder(out: str) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "acme-placeholder")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    old = os.umask(0o077)
    try:
        with open(os.path.join(out, ".edge.key.new"), "wb") as f:
            f.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
        with open(os.path.join(out, ".edge.crt.new"), "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    finally:
        os.umask(old)
    os.chmod(os.path.join(out, ".edge.key.new"), 0o640)
    os.chmod(os.path.join(out, ".edge.crt.new"), 0o644)
    os.replace(os.path.join(out, ".edge.key.new"), os.path.join(out, "edge.key"))
    os.replace(os.path.join(out, ".edge.crt.new"), os.path.join(out, "edge.crt"))


def not_after(path: str) -> str:
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read()).not_valid_after_utc.isoformat()


if __name__ == "__main__":
    if sys.argv[1] == "placeholder":
        placeholder(sys.argv[2])
    elif sys.argv[1] == "not-after":
        print(not_after(sys.argv[2]))
    else:
        sys.exit(2)
