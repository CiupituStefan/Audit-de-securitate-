"""Validation of uploaded documents.

The declared Content-Type is not trusted: the type is determined from the file's
signature (magic bytes), must be in the allow-list and must match the file extension.
PDFs that carry active content (JavaScript, launch actions, embedded files) are
rejected.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass

from fastapi import UploadFile, status

from app.core.config import get_settings
from app.core.errors import AppError

# signature -> (canonical content type, allowed extensions)
_SIGNATURES: tuple[tuple[bytes, str, tuple[str, ...]], ...] = (
    (b"%PDF-", "application/pdf", (".pdf",)),
    (b"\x89PNG\r\n\x1a\n", "image/png", (".png",)),
    (b"\xff\xd8\xff", "image/jpeg", (".jpg", ".jpeg")),
)

# PDF name tokens that indicate active or embedded content.
_PDF_ACTIVE_CONTENT = re.compile(rb"/(JavaScript|JS|Launch|EmbeddedFile|RichMedia|XFA)\b")

ALLOWED_EXTENSIONS = tuple(ext for _, _, exts in _SIGNATURES for ext in exts)


@dataclass(frozen=True)
class ValidatedUpload:
    filename: str
    content_type: str
    data: bytes
    sha256: str

    @property
    def size(self) -> int:
        return len(self.data)


def sanitize_filename(name: str | None) -> str:
    """Keep a display-safe base name: no path, no control characters, bounded length."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    base = unicodedata.normalize("NFC", base)
    base = "".join(ch for ch in base if unicodedata.category(ch)[0] != "C")
    base = re.sub(r"[\"<>:|?*;]", "_", base).strip(" .")
    if not base:
        base = "document"
    if len(base) > 200:
        stem, dot, ext = base.rpartition(".")
        base = (stem[: 200 - len(ext) - 1] + dot + ext) if dot and len(ext) <= 10 else base[:200]
    return base


async def read_validated_upload(file: UploadFile) -> ValidatedUpload:
    return validated(file.filename, await file.read(get_settings().upload_max_bytes + 1))


def validated(name: str | None, data: bytes, *, known: bytes = b"") -> ValidatedUpload:
    """``data``: up to one byte more than allowed. ``known``: a document this platform made,
    which the upload may start with; active content is looked for in what follows it."""
    limit = get_settings().upload_max_bytes
    if len(data) > limit:
        raise AppError(
            "upload.too_large",
            status.HTTP_413_CONTENT_TOO_LARGE,
            max_mb=max(1, limit // (1024 * 1024)),
        )
    if not data:
        raise AppError("upload.empty", status.HTTP_422_UNPROCESSABLE_CONTENT)

    filename = sanitize_filename(name)
    ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
    detected = next(((ct, exts) for sig, ct, exts in _SIGNATURES if data.startswith(sig)), None)
    if detected is None or ext not in detected[1]:
        raise AppError("upload.type_not_allowed", status.HTTP_415_UNSUPPORTED_MEDIA_TYPE)
    content_type = detected[0]
    if content_type == "application/pdf" and _PDF_ACTIVE_CONTENT.search(
        data, len(known) if known and data.startswith(known) else 0
    ):
        raise AppError("upload.active_content", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return ValidatedUpload(
        filename=filename,
        content_type=content_type,
        data=data,
        sha256=hashlib.sha256(data).hexdigest(),
    )
