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
from app.models.technical import (
    Agent,
    AgentRegistrationToken,
    AgentRequestNonce,
    EmergencyStop,
    ProfileConsent,
    TechnicalEvidence,
    TechnicalFinding,
    TechnicalTask,
    TechnicalTaskEvent,
)
from app.models.user import MfaRecoveryCode, User, UserSession, UserToken
from app.models.verification import (
    DomainVerification,
    DomainVerificationCheck,
    IpRangeAttestation,
)

__all__ = [
    "Agent",
    "AgentRegistrationToken",
    "AgentRequestNonce",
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
    "EmergencyStop",
    "IpRangeAttestation",
    "Membership",
    "MfaRecoveryCode",
    "Notification",
    "NotificationPreference",
    "Organization",
    "ProfileConsent",
    "ProviderClientLink",
    "TechnicalEvidence",
    "TechnicalFinding",
    "TechnicalTask",
    "TechnicalTaskEvent",
    "User",
    "UserSession",
    "UserToken",
]
