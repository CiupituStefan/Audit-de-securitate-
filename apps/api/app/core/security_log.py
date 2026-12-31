"""The kinds of events of the security log: who may see each, and with which details
(Sprint 20).

An event belongs to the organisation it was recorded for. It can also be *about* others:
the client whose file the audit firm opened, the organisations a person had access to when
they signed in. ``KINDS`` says it for every action the code records. An action that is not
here is recorded all the same, but no organisation is shown it, and
``tests/test_security_log_kinds.py`` fails.

The words for each action are in ``app/i18n`` (``log.<action>``). See
``docs/SECURITY_LOG.md``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum


class LogCategory(StrEnum):
    SIGN_IN = "sign_in"  # signing in, authenticators, passwords
    PEOPLE = "people"  # who has access, with which role
    SETTINGS = "settings"  # the organisation, company sign-in, own lists and templates
    ASSETS = "assets"  # inventory, proof of ownership, agents
    AUDITS = "audits"  # audits and the work on them
    TESTS = "tests"  # technical tests
    FILES = "files"  # files and documents
    DATA = "data"  # copies, retention, personal data
    PLATFORM = "platform"  # the platform itself: only its administrators


class About(StrEnum):
    """Which organisations, other than the one it was recorded for, an event is about."""

    NOBODY = "nobody"  # or those the caller names
    ACTOR = "actor"  # where the person who acted has access, at that moment
    PERSON = "person"  # where the person it was done to has access
    CLIENT = "client"  # the client of the audit the event names
    ORGANIZATION = "organization"  # the organisation it was done to


class ClientView(StrEnum):
    """What a client sees of an event recorded for the audit firm."""

    NOTHING = "nothing"  # the audit team's own work
    HISTORY = "history"  # addressed to the client: in the audit's history only
    LOG = "log"  # touches the client's data: also in its security log


@dataclass(frozen=True)
class Kind:
    category: LogCategory
    details: frozenset[str] = frozenset()
    about: About = About.NOBODY
    client: ClientView = ClientView.NOTHING
    # The audit team's work, even when it was recorded for the client.
    firm_only: bool = False
    # Shown to no organisation: a person's own account, or the platform.
    private: bool = False
    # In the platform administrators' list.
    platform: bool = False
    # Somebody took a file along: counted for the notice about many downloads.
    download: bool = False


# Never shown with an event of somebody else: free text, and what tells of their own work.
_NOT_FOR_OTHERS = frozenset({"reason", "note", "error", "lead_auditor_id", "changes", "blockers"})

KINDS: dict[str, Kind] = {}


def _add(category: LogCategory, actions: Mapping[str, str], **rules: object) -> None:
    for action, details in actions.items():
        assert action not in KINDS, action
        KINDS[action] = Kind(category, frozenset(details.split()), **rules)  # type: ignore[arg-type]


# --- people and their accounts ------------------------------------------------------------

_add(
    LogCategory.SIGN_IN,
    {
        "auth.login": "reason",
        "auth.logout": "",
        "auth.mfa_verify": "method reason",
        "auth.mfa_enroll_start": "",
        "auth.mfa_enroll_confirm": "",
        "auth.mfa_enabled": "",
        "auth.mfa_replace_start": "",
        "auth.mfa_replaced": "other_sessions_revoked",
        "auth.recovery_codes_renew": "",
        "auth.key_sign_in": "reason",
        "auth.key_added": "reason",
        "auth.key_removed": "other_sessions_revoked",
        "auth.key_copied": "",
        "auth.codes_off": "",
        "auth.codes_on": "",
        "auth.password_change": "other_sessions_revoked",
        "auth.password_reset_request": "",
        "auth.password_reset": "sessions_revoked",
        "auth.sessions_closed": "closed",
        "auth.session_ended": "reason",
        "auth.account_locked": "minutes reason lockouts_24h sessions_revoked",
        "auth.source_locked": "minutes known_source source_locks_24h",
        "auth.distributed_attack_detected": "minutes failures_1h",
    },
    about=About.ACTOR,
)
_add(
    LogCategory.SIGN_IN,
    {
        # Recorded for the organisation it concerns. For the person's own account
        # (``person.*``) it is recorded for none, and none sees it (R115).
        "auth.identity_confirm": "for reason method",
        "auth.sso_login": "how reason detail",
        "auth.sso_link_requested": "",
        "auth.sso_link": "",
        "auth.sso_recovery_sign_in": "",
    },
)
_add(
    LogCategory.PEOPLE,
    {
        "admin.user_deactivate": "sessions_revoked",
        "admin.user_reactivate": "sessions_revoked",
        "admin.user_mfa_reset": "recovery_codes_removed keys_removed sessions_revoked",
    },
    about=About.PERSON,
    platform=True,
)
_add(
    LogCategory.PEOPLE,
    {
        "auth.invitation_accept": "reason sessions_revoked",
        "invitation.create": "role new_account",
        "invitation.cancel": "role",
        "membership.create": "role",
        "membership.update": "changes last_admin reason error",
        "membership.deactivate": "changes last_admin reason",
        "membership.reactivate": "changes",
        "membership.leave": "departure_id handed_over last_admin reason was_active",
        "authz.denied": "permission required audit_id stop_id",
    },
    platform=True,
)
_add(LogCategory.PEOPLE, {"user.profile_update": "fields"}, private=True)
# Names are how the readers of a log know people: those who read about this person see that
# the name changed, from what to what (R125).
_add(
    LogCategory.PEOPLE,
    {"user.name_change": "from to", "user.email_change": "from to"},
    about=About.ACTOR,
)
# Until the new address is proven nothing changed; no organisation is told.
_add(
    LogCategory.PEOPLE,
    {
        "user.email_change_request": "reason",
        "user.email_change_stop": "reason sessions_revoked",
        "user.email_change_withdraw": "",
    },
    private=True,
)

# --- the organisation ---------------------------------------------------------------------

_add(
    LogCategory.SETTINGS,
    {
        "organization.create": "kind slug",
        "organization.update": "changes",
        "organization.activate": "changes",
        "organization.deactivate": "changes stopped_tasks",
        "organization.ending_planned": "planned_on",
        "organization.ending_withdrawn": "planned_on",
        "organization.agent_log_centralization_changed": "enabled reason",
    },
    platform=True,
)
_add(
    LogCategory.SETTINGS,
    {
        "organization.client_link": "link_id",
        "organization.client_link_reactivate": "link_id",
        "organization.client_unlink": "link_id audits authorizations_revoked",
    },
    about=About.ORGANIZATION,
    client=ClientView.LOG,
    platform=True,
)
_add(
    LogCategory.SETTINGS,
    {
        "sso.draft_create": "number",
        "sso.draft_update": "number",
        "sso.draft_discard": "number",
        "sso.test_start": "number",
        "sso.test": "reason detail",
        "sso.approve": "number sso_required",
        "sso.disable": "number sessions_closed",
        "sso.requirement_lift": "",
        "sso.identity_remove": "sessions_closed",
        "signing.policy_update": "before after",
        "signing.profile_create": "provider user_id",
        "signing.profile_revoke": "user_id",
        "questionnaire.template_create": "from_starter",
        "questionnaire.template_new_version": "version",
        "questionnaire.template_save": "version",
        "questionnaire.template_publish": "version sha256",
        "questionnaire.template_retire": "version",
        "questionnaire.template_archive": "",
        "risk.methodology_create": "from_starter",
        "risk.methodology_new_version": "version",
        "risk.methodology_save": "version",
        "risk.methodology_publish": "version sha256",
        "risk.methodology_retire": "version",
        "risk.methodology_archive": "",
        "compliance.catalog_import": "framework version revision content_class created file_sha256",
        "compliance.catalog_review": "status",
        "compliance.catalog_export": "",
        "compliance.mapping_create": "relation",
        "compliance.list_offer": "audit_id",
        "compliance.list_offer_withdraw": "audit_id",
    },
)

# --- inventory, ownership, agents ---------------------------------------------------------

_add(
    LogCategory.ASSETS,
    {
        "asset.create": "asset_name asset_type source audit_id",
        "asset.update": "asset_name fields verification_reset",
        "asset.verify": "asset_name method",
        "asset.business_context": "fields",
        "asset.software_create": "asset_id product version source",
        "asset.software_update": "asset_id product fields current previous justification "
        "matches_flagged",
        "asset.software_retire": "asset_id matches_flagged justification",
        "asset.software_verify": "asset_id product method cpe_verified version_verified",
        "ownership.domain_challenge": "domain expires_at",
        "ownership.domain_check": "domain result resolver",
        "ownership.domain_revoke": "domain",
        "ownership.ip_attestation_submit": "cidr authorized_person document_id",
        "ownership.ip_attestation_confirm": "cidr note error",
        "ownership.ip_attestation_reject": "cidr note",
        "ownership.ip_attestation_revoke": "cidr",
        "agent.registration_token_create": "kind audit_id profiles expires_at",
        "agent.registration_token_revoke": "",
        "agent.enroll": "kind version token_id cert_serial cert_not_after reason",
        "agent.certificate_renew": "cert_serial previous_serial",
        "agent.online": "kind offline_since seconds_offline",
        "agent.offline": "kind last_heartbeat_at offline_after_seconds",
        "agent.revoke": "reason stopped_tasks",
    },
)

# --- audits -------------------------------------------------------------------------------

_add(
    LogCategory.AUDITS,
    {
        "audit.create": "audit_id reference client_organization_id lead_auditor_id",
        "audit.update": "audit_id changes",
        "audit.status_change": "audit_id from to reason blockers error",
        "scope.version_create": "audit_id version based_on",
        "scope.update": "audit_id version fields",
        "scope.submit": "audit_id version",
        "scope.approve": "audit_id version superseded note error",
        "scope.reject": "audit_id version superseded note",
        "authorization.create": "audit_id version scope_version asset_count valid_from valid_until",
        "authorization.update": "audit_id version fields",
        "authorization.submit": "audit_id version",
        "authorization.approve": "audit_id version valid_until",
        "authorization.revoke": "audit_id version reason cause",
        "authorization.document_upload": "audit_id authorization_version document_version "
        "filename size_bytes sha256 scan_status",
        # Who of the firm works on the audit, and so can open what the client gave.
        "team.add": "audit_id role",
        "team.change": "audit_id error",
        "team.change_assignment": "audit_id fields",
        "team.change_role": "audit_id from to",
        "team.change_status": "audit_id from to",
        "team.remove": "audit_id role",
    },
    about=About.CLIENT,
    client=ClientView.LOG,
)
_add(
    LogCategory.AUDITS,
    {
        "request.create": "audit_id kind",
        "request.review": "audit_id",
        "request.decide": "audit_id decision",
        "request.reopen": "audit_id",
        "questionnaire.return": "audit_id from to",
        "questionnaire.complete": "audit_id from to",
        "contestation.respond": "audit_id contestation status",
        "contestation.request_info": "audit_id contestation status",
        "contestation.extend": "audit_id contestation status stage until",
        "contestation.decide": "audit_id contestation status change",
        "risk.register_share": "audit_id",
        "risk.acceptance_decision": "audit_id decision",
        "risk.client_update_review": "audit_id decision",
        "report.publish": "audit_id from to",
    },
    client=ClientView.HISTORY,
)
_add(
    LogCategory.AUDITS,
    {
        "request.respond": "audit_id",
        "questionnaire.create": "audit_id number sent template_version_id",
        "questionnaire.update": "audit_id",
        "questionnaire.send": "audit_id from to",
        "questionnaire.cancel": "audit_id from to",
        "questionnaire.review": "audit_id question_key decision request_id",
        "questionnaire.answer": "audit_id question_key version cleared",
        "questionnaire.submit": "audit_id",
        "contestation.open": "audit_id contestation grounds status target target_kind",
        "contestation.reply": "audit_id contestation status",
        "contestation.withdraw": "audit_id contestation status",
        "contestation.cite_document": "audit_id contestation share_id status",
        "conversation.open": "audit_id subject_type internal",
        "conversation.message": "audit_id conversation_id attachments length",
        "calendar.create": "audit_id kind",
        "calendar.update": "audit_id fields",
        "calendar.cancel": "audit_id",
        "task.create": "audit_id priority",
        "task.update": "audit_id fields",
        "task.transition": "audit_id from to",
        "risk.create": "audit_id number",
        "risk.update": "audit_id fields",
        "risk.status": "audit_id from to",
        "risk.rate": "audit_id kind",
        "risk.source_add": "audit_id kind source_id",
        "risk.source_remove": "audit_id source",
        "risk.carry_over": "audit_id share_id",
        "risk.register_create": "audit_id methodology_version_id",
        "risk.client_update": "audit_id kind",
        "risk.acceptance_request": "audit_id level requires_approval",
        "client_risk.update": "fields",
        "client_risk.due_date": "",
        "client_risk.date_decision": "decision",
        "client_risk.progress": "",
        "client_risk.done": "",
        "client_risk.reopen": "",
        "client_risk.import": "count",
        "client_risk.merge": "into",
        "client_risk.unmerge": "",
        "client_risk.share": "entries",
        "client_risk.withdraw": "share",
        "client_fix.update": "fields",
        "client_fix.due_date": "",
        "client_fix.date_decision": "decision",
        "client_fix.progress": "",
        "client_fix.done": "",
        "client_fix.reopen": "",
        "client_fix.import": "count",
        "client_fix.share": "entries",
        "client_fix.withdraw": "share",
        "client_fix.verify": "audit_id result verification_id",
        "remediation.plan": "audit_id",
        "remediation.request_retest": "audit_id",
        "vuln.comment": "audit_id",
        "vuln.exception_request": "audit_id match_id kind expires_on",
        "vuln.exception_decision": "audit_id match_id approved reason",
        "vuln.exception_revoke": "audit_id match_id",
        "vuln.remediation_progress": "audit_id match_id status",
    },
)
_add(
    LogCategory.AUDITS,
    {
        "compliance.assess": "audit_id framework control_id status",
        "vuln.correlate": "audit_id evaluated created flagged unchanged not_affected rule_version",
        "vuln.finding_linked": "audit_id finding_id",
        "vuln.review_acknowledged": "audit_id",
        "vuln.decision": "audit_id cve from to",
        "vuln.assessment": "audit_id match_id engine level score",
        "vuln.cvss_context": "audit_id match_id full_vector",
        "vuln.control_verified": "audit_id match_id",
        "vuln.remediation_required": "audit_id match_id priority",
        "vuln.retest": "audit_id match_id result",
        "vuln.close": "audit_id",
        "technical.finding_review": "audit_id cve from to severity",
        "technical.finding_contested_change": "audit_id contestation kind from to",
        "report.create": "audit_id kind",
        "report.version_generate": "audit_id report_id number snapshot_sha256",
        "report.version_edit": "audit_id fields",
        "report.item_decision": "audit_id item_type item_id decision",
        "report.submit": "audit_id from to",
        "report.complete_review": "audit_id from to",
        "report.return": "audit_id from to",
        "report.approval_requested": "audit_id from to job_id",
        "report.approve": "audit_id kind reason version_id pdf_sha256 pdfa",
        "report.render_requested": "audit_id version_id kind format",
        "report.render_cancel": "audit_id",
        "report.render_failed": "version_id kind error",
        "report.verify": "audit_id final reproducible snapshot_hash_ok artifacts_stored_ok "
        "signature_ok artifact_profile pdfa_status",
        "report.integrity_failure": "audit_id error",
        "report.signature": "audit_id provider qualified status reason",
        "report.signed_copy": "audit_id reason sha256",
        "report.signature_cancel": "audit_id signature_id stage",
        "report.signature_callback": "state status reason",
        "report.signature_provider_error": "provider kind error",
    },
    firm_only=True,
)

# --- technical tests ----------------------------------------------------------------------

_add(
    LogCategory.TESTS,
    {
        "technical.task_create": "audit_id asset_id profile location target_network executor_id",
        "technical.task_start": "audit_id profile executor_id execution_id",
        "technical.task_result": "audit_id status outcomes interrupted findings error_codes "
        "executor_id execution_id",
        "technical.task_halt": "audit_id status halt_state termination executor_id execution_id",
        "technical.emergency_stop": "audit_id scope stop_id stopped_tasks reason",
        "technical.emergency_stop_lift": "stop_id reason",
    },
    about=About.CLIENT,
    client=ClientView.LOG,
)
_add(
    LogCategory.TESTS,
    {
        "technical.consent_grant": "audit_id profile",
        "technical.consent_revoke": "audit_id profile",
    },
)
_add(
    LogCategory.TESTS,
    {
        "technical.gate": "audit_id phase profile location asset_id target_network executor_id "
        "failed_checks",
        "technical.task_claim": "audit_id executor_id execution_id attempt not_after "
        "payload_sha256 signing_key_id",
        "technical.evidence_verify": "audit_id intact",
        "technical.evidence_review": "audit_id validation",
    },
    firm_only=True,
)

# --- files --------------------------------------------------------------------------------

_add(
    LogCategory.FILES,
    {
        "authorization.document_download": "audit_id document_version scan_status",
        "request.download": "audit_id scan_status",
        "questionnaire.download": "audit_id scan_status",
        "contestation.download": "audit_id scan_status",
        "client_fix.download": "audit_id scan_status",
        "library.audit_download": "audit_id share_id version classification",
        "technical.evidence_download": "audit_id sha256",
    },
    about=About.CLIENT,
    client=ClientView.LOG,
    download=True,
)
_add(
    LogCategory.FILES,
    {
        # The file may belong to an internal conversation or to a vulnerability that is not
        # confirmed: the caller says when it is the client's to know.
        "conversation.download": "audit_id scan_status",
        "vuln.document_download": "audit_id scan_status",
        "report.download": "audit_id version_id format final",
        "library.download": "scan_status",
    },
    download=True,
)
_add(
    LogCategory.FILES,
    {"report.snapshot_download": "audit_id"},
    firm_only=True,
    download=True,
)
_add(
    LogCategory.FILES,
    {
        "library.create": "",
        "library.update": "fields",
        "library.status": "status",
        "library.upload": "document_id version filename size_bytes sha256",
        "library.share": "audit_id document_id version status",
        "library.share_decision": "audit_id decision",
        "library.share_revoke": "audit_id",
        "library.link": "audit_id kind source_id risk_id target",
        "library.unlink": "audit_id link_id",
        "library.review": "audit_id status",
        "library.scan": "document_id number result",
        "request.upload": "audit_id request_id version library_version_id filename size_bytes "
        "sha256",
        "questionnaire.upload": "audit_id questionnaire_id question_key version "
        "library_version_id filename size_bytes sha256",
        "contestation.upload": "audit_id contestation file_id status sha256",
        "conversation.upload": "audit_id conversation_id filename size_bytes sha256",
        "client_fix.upload": "audit_id file_id sha256",
        "vuln.document_upload": "audit_id match_id filename size_bytes sha256",
        "document.scan": "audit_id result owner_kind owner_id match_id",
        "document.integrity_failure": "audit_id error",
        # What the regular check found: recorded for whoever the file belongs to.
        "file.check": "result kind audit_id filename",
        "document.purge": "audit_id reason",
    },
)

# --- copies, retention, personal data -----------------------------------------------------

_add(
    LogCategory.DATA,
    {"retention.item": "audit_id list_id status sha256 error"},
    about=About.CLIENT,
    client=ClientView.LOG,
)
_add(
    LogCategory.DATA,
    {
        "data_export.requested": "lang",
        "data_export.ready": "size_bytes",
        "data_export.failed": "error",
        "data_export.expired": "",
        "data_export.replaced": "by",
        "data_export.deleted": "reason",
        "data_export.erased": "parts",
        "retention.policy_create": "periods",
        "retention.policy_update": "periods",
        "retention.policy_approve": "number",
        "retention.list_create": "list",
        "retention.list_items": "count excluded",
        "retention.list_submit": "",
        "retention.list_approve": "",
        "retention.list_reject": "",
        "retention.list_cancel": "",
        "retention.hold_place": "audit_id hold scope",
        "retention.hold_keep": "",
        "retention.hold_release_request": "",
        "retention.hold_release": "",
        "retention.notifications": "removed read_before",
    },
)
_add(LogCategory.DATA, {"data_export.downloaded": "part sha256 error"}, download=True)
_add(
    LogCategory.DATA,
    {
        # Only the requests of the organisation itself are recorded for it.
        "person.search": "found",
        "person.removal_request": "by",
        "person.removal_cancel": "",
    },
    platform=True,
)
_add(
    LogCategory.DATA,
    {
        "person.removal_prepare": "",
        "person.removal_approve": "",
        "person.removal_refuse": "",
        "person.removed": "address_changes code company_accounts links "
        "named_in_notifications notifications preferences recovery_codes sessions sign_in",
    },
    private=True,
    platform=True,
)
_add(LogCategory.DATA, {"person.copy": ""}, private=True)

# Who took the log along. A platform administrator who takes theirs is recorded for no
# organisation.
_add(
    LogCategory.DATA,
    {"security_log.file": "format since until events sha256 last_hash"},
    platform=True,
)

# --- the platform -------------------------------------------------------------------------

_add(
    LogCategory.PLATFORM,
    {
        "admin.email_suppression_lifted": "reason suppression_reason recipient_domain",
        "user.platform_admin_created": "via",
        "platform_admin.propose": "reason",
        "platform_admin.approve": "new_account",
        "platform_admin.refuse": "reason",
        "platform_admin.withdraw": "reason",
        "platform_admin.accept": "",
        "platform_admin.decline": "",
        "platform_admin.expire": "",
        "platform_admin.end": "reason own_wish sessions_revoked",
        "agent.auth": "reason",
        "rate_limit.exceeded": "category",
        "email.webhook_rejected": "bytes",
        "email.suppressed": "reason source kind status recipient_domain",
        "encryption.reencrypted": "",
        "storage.reencrypted": "key moved older_versions missing damaged no_key refused",
        "db.integrity_drift": "",
        "trust.list_sync": "reason sequence_number snapshot_id sha256 signer_sha256",
        "vuln.feed_sync_requested": "mode cve_id",
        "vuln.epss_import": "file bytes sha256 score_date rows error",
        "vuln.risk_model_created": "version",
        "vuln.risk_model_activated": "version previous",
    },
    private=True,
    platform=True,
)


def shown_details(action: str, *, of_others: bool) -> frozenset[str]:
    """The details of an event its reader may see: all of its kind or, when it was
    recorded for another organisation, those without that one's own words."""
    kind = KINDS[action]
    return kind.details - _NOT_FOR_OTHERS if of_others else kind.details


# What an organisation is shown of the events recorded for it. A client is not shown the
# audit team's work, even when it was recorded for the client.
OWN_FIRM = frozenset(a for a, k in KINDS.items() if not k.private)
OWN_CLIENT = frozenset(a for a, k in KINDS.items() if not k.private and not k.firm_only)
# Recorded for another organisation, or for none, and about this one.
ABOUT_ORGANIZATION = frozenset(
    a
    for a, k in KINDS.items()
    if not k.private and not k.firm_only and (k.about != About.NOBODY or k.download)
)
# Earlier events, found through the audit they name: only the kinds that need no judgement
# of the moment.
EARLIER_OF_AUDITS = frozenset(
    a for a, k in KINDS.items() if k.about == About.CLIENT and k.client == ClientView.LOG
)
EARLIER_OF_LINKS = frozenset(a for a, k in KINDS.items() if k.about == About.ORGANIZATION)
EARLIER_OF_PERSONS = frozenset(a for a, k in KINDS.items() if k.about == About.PERSON)
OF_ACCOUNTS = frozenset(a for a, k in KINDS.items() if k.about == About.ACTOR)
CLIENT_HISTORY = frozenset(a for a, k in KINDS.items() if k.client != ClientView.NOTHING)
PLATFORM = frozenset(a for a, k in KINDS.items() if k.platform)
# What a person is shown of the log about their own account: what they did with it…
OWN_ACCOUNT = frozenset(a for a, k in KINDS.items() if k.category == LogCategory.SIGN_IN) | {
    "user.name_change",
    "user.email_change",
    "user.email_change_request",
    "user.email_change_stop",
    "user.email_change_withdraw",
    "user.profile_update",
    "auth.invitation_accept",
    "person.copy",
    "platform_admin.accept",
    "platform_admin.decline",
}
# …and what was done to it.
DONE_TO_ACCOUNT = EARLIER_OF_PERSONS | {"platform_admin.end"}
DOWNLOADS = frozenset(a for a, k in KINDS.items() if k.download)
