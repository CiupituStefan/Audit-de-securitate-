"""Sprint 05.2: EPSS score history is immutable at the database level.

Until now only the application guaranteed that ``vulnerability_epss_scores`` rows are
never rewritten (inserts with ON CONFLICT DO NOTHING). This revision adds the same
append-only triggers as ``risk_assessments`` (function ``vuln_append_only_guard`` from
revision 0005): UPDATE, DELETE and TRUNCATE are refused. The only UPDATE let through
is the one PostgreSQL itself performs for ``ON DELETE SET NULL`` on ``sync_run_id``
(every other column unchanged). Deleting a vulnerability that has EPSS history is
therefore refused as well (vulnerabilities are never deleted by the platform).

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-11
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007"
down_revision: str | Sequence[str] | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("""
        CREATE TRIGGER vulnerability_epss_scores_no_update_delete
        BEFORE UPDATE OR DELETE ON vulnerability_epss_scores
        FOR EACH ROW EXECUTE FUNCTION vuln_append_only_guard('sync_run_id');
    """)
    op.execute("""
        CREATE TRIGGER vulnerability_epss_scores_no_truncate
        BEFORE TRUNCATE ON vulnerability_epss_scores
        FOR EACH STATEMENT EXECUTE FUNCTION vuln_append_only_guard('sync_run_id');
    """)


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS vulnerability_epss_scores_no_truncate ON vulnerability_epss_scores"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS vulnerability_epss_scores_no_update_delete "
        "ON vulnerability_epss_scores"
    )
