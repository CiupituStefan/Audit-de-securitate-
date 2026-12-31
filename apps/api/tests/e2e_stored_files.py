"""E2E helper (Sprint 23): the nightly check of stored files, now, on the end-to-end database.

    uv run python tests/e2e_stored_files.py check
    uv run python tests/e2e_stored_files.py hide <file name>      # it is gone from the disk
    uv run python tests/e2e_stored_files.py put-back <file name>  # and back, as from a backup

It refuses any other database than the end-to-end one.
"""

from __future__ import annotations

import sys
from pathlib import Path

from sqlalchemy import select, text

from app.core.config import get_settings
from app.db.session import get_sessionmaker
from app.models import OperationFile
from app.services.storage import get_document_store
from app.services.stored_files import checks


def main(what: str, filename: str | None) -> None:
    settings = get_settings()
    if "e2e" not in settings.database_url.rsplit("/", 1)[-1] or settings.environment != "test":
        raise SystemExit("refused: not the end-to-end test database")
    with get_sessionmaker()() as db:
        if what == "check":
            # As many nights as it takes until every file had its turn.
            for _ in range(50):
                checks.run(db, get_document_store())
                if checks.overview(db)["never_checked"] == 0:
                    return
            raise SystemExit("some files never had their turn")
        keys = db.scalars(
            select(OperationFile.storage_key).where(OperationFile.filename == filename)
        ).all()
        assert keys
        for key in keys:
            path = Path(settings.storage_local_dir) / key
            away = path.with_name(path.name + ".away")
            path.rename(away) if what == "hide" else away.rename(path)
        if what == "hide":  # their turn comes tonight
            db.execute(
                text("DELETE FROM stored_file_checks WHERE storage_key = ANY(:k)"),
                {"k": list(keys)},
            )
            db.commit()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
