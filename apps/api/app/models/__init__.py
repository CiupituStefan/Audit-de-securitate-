"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from app.models.asset import Asset
from app.models.audit import (
    Audit,
    AuditAuthorization,
    AuditScopeVersion,
    AuditTeamMember,
    AuthorizationAsset,
    AuthorizationDocument,
    ProviderClientLink,
)
from app.models.audit_event import AuditEvent
from app.models.notification import Notification, NotificationPreference
from app.models.organization import Membership, Organization
from app.models.user import MfaRecoveryCode, User, UserSession, UserToken
from app.models.verification import (
    DomainVerification,
    DomainVerificationCheck,
    IpRangeAttestation,
)

__all__ = [
    "Asset",
    "Audit",
    "AuditAuthorization",
    "AuditEvent",
    "AuditScopeVersion",
    "AuditTeamMember",
    "AuthorizationAsset",
    "AuthorizationDocument",
    "DomainVerification",
    "DomainVerificationCheck",
    "IpRangeAttestation",
    "Membership",
    "MfaRecoveryCode",
    "Notification",
    "NotificationPreference",
    "Organization",
    "ProviderClientLink",
    "User",
    "UserSession",
    "UserToken",
]
