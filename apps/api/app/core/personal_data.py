"""What the database may hold about a person, column by column (Sprint 19).

Every text or JSON column and every reference to an account has a class here, with what
happens to it when a person is removed. ``tests/test_personal_data_map.py`` fails for a
column that has none, so a new one makes somebody decide. ``docs/PERSONAL_DATA.md`` says
the same in words.
"""

from __future__ import annotations

from enum import StrEnum


class Held(StrEnum):
    NOTHING = "nothing"  # names of things, codes, sums, states
    DELETED = "deleted"  # belongs to the account and goes with it
    REPLACED = "replaced"  # the name and the address of the account
    PERSON = "person"  # made for somebody's name; changed on its own page while it can be
    TEXT = "text"  # written by people; may name anybody; not searched
    HISTORY = "history"  # append-only: who did what
    PUBLISHED = "published"  # reports, signatures and what was shown to somebody
    FILE = "file"  # names and descriptions of uploaded files


N, D, R, P, T, H, S, F = (
    Held.NOTHING,
    Held.DELETED,
    Held.REPLACED,
    Held.PERSON,
    Held.TEXT,
    Held.HISTORY,
    Held.PUBLISHED,
    Held.FILE,
)

_EVENT = {N: "action actor_side from_status to_status", H: "note details"}
_UPLOAD = {
    N: "content_type sha256 storage_key scan_engine scan_signature scan_error",
    F: "filename description",
}

COLUMNS: dict[str, dict[Held, str]] = {
    # --- the account
    "users": {
        R: "email full_name",
        D: "password_hash mfa_secret_encrypted mfa_pending_secret_encrypted",
        N: "locale",
    },
    "user_sessions": {D: "token_hash csrf_token_hash ip_address user_agent", N: "mfa_method"},
    "user_tokens": {D: "token_hash", N: "purpose"},
    "mfa_recovery_codes": {D: "code_hash"},
    "user_keys": {D: "name", N: "transports"},
    "user_key_challenges": {N: "challenge_hash purpose"},
    "email_changes": {D: "old_email new_email confirm_hash stop_hash", N: "outcome"},
    # the address and the name only while there is no account to point to
    "platform_admin_grants": {
        D: "email full_name",
        T: "reason end_reason",
        N: "locale via outcome",
    },
    "notifications": {D: "params link dedupe_key email_error", N: "email_status"},
    "sso_identities": {D: "email subject", N: "issuer"},
    "sso_attempts": {
        D: "link_email link_subject link_hash state_hash browser_hash nonce_hash verifier_encrypted"
    },
    "email_suppressions": {
        # the address only as a sum; needed to not write to a mailbox that refused us
        N: "address_sha256 reason source status_code recipient_domain last_message_id"
    },
    "person_removals": {
        T: "reason decision_note",
        N: "status code",
        H: "blocked result",
    },
    "person_removal_events": {N: "kind", H: "details"},
    "membership_departures": {H: "items"},
    # --- the log
    "audit_events": {
        H: "actor_email ip_address user_agent target_id details",
        N: "action outcome target_type request_id",
    },
    # --- organisations and assets
    "organizations": {N: "name slug country_code"},
    "provider_client_links": {T: "revocation_reason"},
    "assets": {
        P: "owner_name owner_email",
        T: "description verification_method business_context_note",
        N: "name ip_address hostname operating_system",
    },
    "asset_criticality_history": {H: "previous current justification"},
    "asset_software": {
        T: "notes",
        N: "vendor product version cpe cpe_vendor cpe_product evidence package_manager "
        "architecture distributor source_package retired_reason",
    },
    "software_inventory_collections": {
        N: "agent_version status sources os_release evidence_ids sha256 error_codes"
    },
    "domain_verifications": {N: "domain token"},
    "domain_verification_checks": {N: "query_name resolver evidence"},
    "ip_range_attestations": {
        P: "authorized_person_name authorized_person_title",
        T: "statement decision_note",
        N: "cidr",
    },
    # --- audits
    "audits": {T: "title description cancellation_reason", N: "reference"},
    "audit_scope_versions": {
        T: "objectives systems infrastructure locations networks domains cloud_services "
        "exclusions limitations methodology change_summary decision_note",
        N: "frameworks",
    },
    "audit_authorizations": {
        P: "client_signatory_name client_signatory_title client_signatory_email",
        T: "operational_restrictions notes revocation_reason",
    },
    "authorization_documents": {
        F: "filename",
        N: "content_type sha256 storage_key details scan_engine scan_signature scan_error",
    },
    "audit_team_members": {T: "responsibilities status_reason", N: "domains"},
    "audit_team_events": _EVENT,
    "calendar_events": {
        T: "title description location cancel_reason",
        N: "timezone idempotency_key",
    },
    "calendar_event_history": _EVENT,
    "audit_tasks": {T: "title description status_note", N: "idempotency_key"},
    "audit_task_events": _EVENT,
    "document_requests": {
        T: "title description response_text decision_note",
        N: "idempotency_key",
    },
    "document_request_events": _EVENT,
    "conversations": {T: "title"},
    "messages": {T: "body", N: "author_side attachment_ids idempotency_key"},
    "operation_files": {**_UPLOAD, N: _UPLOAD[N] + " uploaded_side", H: "provenance"},
    # --- questionnaires
    "questionnaire_templates": {N: "name"},
    "questionnaire_template_versions": {N: "definition definition_sha256"},
    "questionnaire_template_events": _EVENT,
    "questionnaire_control_links": {N: "question_key framework control_id"},
    "audit_questionnaires": {T: "instructions return_note", N: "idempotency_key"},
    "questionnaire_answers": {T: "value review_note", N: "question_key"},
    "questionnaire_events": {**_EVENT, N: _EVENT[N] + " question_key"},
    # --- technical testing
    "agents": {
        T: "revocation_reason",
        N: "name allowed_profiles cert_serial version hostname os_info last_seen_ip",
    },
    "agent_registration_tokens": {N: "token_hash name allowed_profiles"},
    "agent_log_receipts": {N: "event_id"},
    "agent_request_nonces": {N: "nonce"},
    "profile_consents": {T: "note", N: "profile_key"},
    "emergency_stops": {T: "reason lift_reason"},
    "technical_tasks": {
        T: "stop_reason",
        N: "target_network profile_key envelope payload_sha256 nonce block_reasons result_summary",
    },
    "technical_task_events": {N: "kind", H: "details"},
    "technical_evidence": {
        T: "review_note",
        N: "check_type target scanner_name scanner_version profile_key sha256 storage_key "
        "provenance error_code",
    },
    "technical_findings": {
        T: "review_note",
        N: "target fingerprint rule_id category scanner params external_title references cve",
    },
    # --- vulnerabilities (the public catalogue holds nobody's data)
    "vulnerabilities": {
        N: "cve_id description nvd_status nvd_source_identifier cwes references nvd_raw "
        "nvd_raw_sha256 cvss_version cvss_vector cvss_severity cvss_source kev_required_action "
        "kev_notes kev_ransomware_use kev_catalog_version kev_raw epss_model_version epss_raw"
    },
    "vulnerability_cpe_ranges": {
        N: "criteria part vendor product version version_start_including "
        "version_start_excluding version_end_including version_end_excluding match_criteria_id"
    },
    "vulnerability_cvss_metrics": {
        N: "version source metric_type vector source_severity validation_detail calculator"
    },
    "vulnerability_epss_scores": {N: "model_version"},
    "vulnerability_history": {N: "change previous current"},
    "feed_sync_runs": {N: "mode params dataset_version cursor error_code error_detail"},
    "vulnerability_matches": {
        T: "decision_note",
        N: "product version method confidence rule_version evidence needs_review_reason",
    },
    "vulnerability_match_events": {
        N: "kind from_status to_status actor_side",
        H: "note details",
    },
    "vulnerability_match_findings": {T: "note", N: "method"},
    "vulnerability_documents": {**_UPLOAD, N: _UPLOAD[N] + " uploaded_side"},
    "vulnerability_exceptions": {
        P: "responsible_name responsible_email",
        T: "reason compensating_controls decision_note control_verification_note",
        N: "requested_side",
    },
    "vulnerability_retests": {T: "note", N: "document_ids"},
    "remediations": {
        P: "owner_name owner_email",
        T: "recommendation measure",
        N: "priority_basis",
    },
    "remediation_events": _EVENT,
    "cvss_context_assessments": {
        T: "justification",
        N: "cvss_version base_vector supplemental_metrics full_vector v4_nomenclature calculator",
    },
    "risk_models": {N: "name config", T: "rationale"},
    "risk_assessments": {
        T: "justification auditor_note",
        N: "engine_version inputs missing factors confidence inputs_sha256",
    },
    # --- compliance
    "compliance_catalogs": {
        N: "framework name version language content_class publisher source_url source_document "
        "source_sha256 published_on licence usage_rights verification_status verification_note "
        "completeness completeness_note content_sha256"
    },
    "compliance_catalog_controls": {
        N: "control_id parent_control_id kind title body title_translations source_ref"
    },
    "compliance_catalog_events": {N: "kind", H: "details"},
    "compliance_mappings": {
        N: "content_class from_control_id to_control_id relation",
        T: "rationale",
    },
    "compliance_assessments": {
        T: "justification recommendation",
        N: "catalog_version framework framework_version control_id evidence_refs finding_refs",
    },
    "compliance_assessment_sources": {
        P: "observed_who",
        T: "label observed_text",
        N: "kind sha256 method",
    },
    "audit_control_lists": {N: "framework list_version"},
    "control_list_offers": {N: "status"},
    # --- reports and signatures
    "report_versions": {
        S: "snapshot dataset executive_summary auditor_conclusion recommendations "
        "limitations_note reason artifact_validation",
        N: "template_key sections snapshot_schema snapshot_sha256 "
        "artifact_html_sha256 artifact_html_key artifact_pdf_sha256 artifact_pdf_key "
        "artifact_profile",
    },
    "report_version_events": {N: "kind from_status to_status", H: "note details"},
    "report_item_decisions": {T: "justification", N: "item_type source_status"},
    "report_render_jobs": {
        T: "note",
        N: "snapshot_sha256 kind output_format idempotency_key worker_ref error_code "
        "result_pdf_key result_pdf_sha256 result_html_key result_html_sha256 result_sha256 "
        "artifact_profile pdfa_validation",
    },
    "report_render_job_events": {N: "kind from_status to_status", H: "details"},
    "report_signatures": {
        S: "certificate validation independent_validation signing_policy",
        N: "provider provider_version artifact_sha256 request_ref signature signature_algorithm "
        "legal_effect error_code policy idempotency_key external_ref provider_status "
        "signed_document_key signed_document_sha256 stage confirmed_document_sha256",
    },
    "report_signature_events": {N: "provider kind provider_event_id", H: "details"},
    "report_signer_profiles": {S: "identifier_hint identifier_sha256", N: "provider"},
    "report_signing_policies": {N: "signer_rule"},
    # certificates of the providers on the public EU lists
    "trusted_list_snapshots": {
        N: "kind territory location status reason sha256 signer_sha256 signer_subject "
        "verified_with checks"
    },
    "trusted_list_services": {
        N: "territory tsp_name tsp_trade_names service_type service_name status additional "
        "qualifiers certificate_sha256 certificates certificate_subjects subject_names skis "
        "history"
    },
    # --- risks
    "risk_methodologies": {N: "name"},
    "risk_methodology_versions": {N: "definition definition_sha256"},
    "risk_methodology_events": _EVENT,
    "audit_risks": {
        T: "title description threat vulnerability consequence existing_controls treatment_plan "
        "closed_reason",
        N: "categories asset_ids control_refs idempotency_key",
    },
    "risk_ratings": {T: "rationale", N: "kind"},
    "risk_sources": {T: "label note"},
    "risk_acceptances": {T: "justification decision_note"},
    "risk_client_updates": {T: "body review_note"},
    "risk_events": _EVENT,
    "client_risks": {
        T: "title description threat vulnerability consequence existing_controls treatment_plan"
    },
    "client_risk_assessments": {T: "closed_reason"},
    "client_risk_updates": {T: "body review_note"},
    "client_risk_shares": {S: "seen"},
    "client_risk_events": _EVENT,
    # --- problems to fix
    "client_fixes": {
        T: "recommendation plan",
        N: "identity title rule_id framework control_id target",
    },
    "client_fix_occurrences": {P: "owner_name"},
    "client_fix_updates": {T: "body review_note"},
    "client_fix_verifications": {T: "note", N: "evidence_ids file_ids"},
    "client_fix_shares": {S: "seen"},
    "client_fix_events": _EVENT,
    # --- the client's documents
    "library_documents": {T: "title description", N: "tags idempotency_key"},
    "library_document_versions": {
        F: "filename note",
        H: "provenance",
        N: "content_type sha256 storage_key scan_engine scan_signature scan_error",
    },
    "library_shares": {T: "note decision_note revoke_note", N: "origin"},
    "library_evidence_links": {T: "note", N: "framework control_id target_key label"},
    "library_reviews": {T: "note internal_note"},
    "library_events": _EVENT,
    # --- contestations
    "finding_contestations": {
        T: "statement info_note info_reply response response_internal_note decision_note "
        "decision_internal_note withdraw_note",
        N: "target_label target_status proposed_outcome change idempotency_key",
    },
    "contestation_events": _EVENT,
    # --- retention, exports, sign-in through a company account
    "retention_policies": {T: "note", N: "periods"},
    "legal_holds": {T: "reason case_reference release_note"},
    "disposal_lists": {T: "decision_note"},
    "disposal_items": {N: "label sha256 error", T: "note"},
    "retention_events": _EVENT,
    "data_exports": {N: "lang status worker_ref error_code summary"},
    "data_export_parts": {N: "storage_key sha256"},
    "data_export_events": {N: "kind", H: "details"},
    "relationship_endings": {N: "status"},
    "sso_connections": {N: "display_name issuer client_id client_secret_encrypted domains"},
    "sso_active_domains": {N: "domain"},
    "sso_events": _EVENT,
    # --- the platform itself
    "stored_file_checks": {N: "storage_key source key_name result"},
    "storage_keys": {N: "name"},
    "db_integrity_baselines": {N: "digest objects recorded_by schema_revision"},
}

# Rows of the account that are deleted with it, by their reference to it.
DELETED_ROWS: dict[str, str] = {
    "mfa_recovery_codes": "user_id",
    "user_keys": "user_id",
    "user_key_challenges": "user_id",
    "user_sessions": "user_id",
    "user_tokens": "user_id",
    "notifications": "user_id",
    "notification_preferences": "user_id",
    "sso_attempts": "user_id",
    "email_changes": "user_id",
}

# Every other reference to an account stays, and shows the name of the account: once that
# is replaced, so is the name everywhere the record is read.
AREAS: dict[str, str] = {
    "membership": "memberships membership_departures",
    "company_account": "sso_identities",
    "organisation": "provider_client_links assets asset_criticality_history asset_software "
    "domain_verifications domain_verification_checks ip_range_attestations",
    "audits": "audits audit_scope_versions audit_authorizations authorization_documents "
    "audit_team_members audit_team_events",
    "operations": "calendar_events calendar_event_attendees calendar_event_history audit_tasks "
    "audit_task_events document_requests document_request_events conversations messages "
    "message_receipts operation_files",
    "questionnaires": "questionnaire_templates questionnaire_template_versions "
    "questionnaire_template_events audit_questionnaires questionnaire_answers "
    "questionnaire_events",
    "technical": "agents agent_registration_tokens profile_consents emergency_stops "
    "technical_tasks technical_task_events technical_evidence technical_findings",
    "vulnerabilities": "feed_sync_runs vulnerability_matches vulnerability_match_events "
    "vulnerability_match_findings vulnerability_documents vulnerability_exceptions "
    "vulnerability_retests remediations remediation_events cvss_context_assessments risk_models "
    "risk_assessments",
    "compliance": "compliance_catalogs compliance_catalog_events compliance_mappings "
    "compliance_assessments audit_control_lists control_list_offers",
    "reports": "reports report_versions report_version_events report_item_decisions "
    "report_render_jobs report_render_job_events report_signatures report_signature_events "
    "report_signer_profiles report_signing_policies",
    "risks": "risk_methodologies risk_methodology_versions risk_methodology_events "
    "risk_registers audit_risks risk_ratings risk_sources risk_acceptances risk_client_updates "
    "risk_events client_risks client_risk_updates client_risk_shares client_risk_events",
    "fixes": "client_fixes client_fix_updates client_fix_verifications client_fix_shares "
    "client_fix_events",
    "documents": "library_documents library_document_versions library_shares "
    "library_evidence_links library_reviews library_events contestation_documents",
    "contestations": "finding_contestations contestation_events",
    "administration": "retention_policies legal_holds disposal_lists retention_events "
    "data_exports data_export_events relationship_endings sso_connections sso_events "
    "email_suppressions person_removals person_removal_events platform_admin_grants",
}
AREA_OF: dict[str, str] = {t: area for area, tables in AREAS.items() for t in tables.split()}


def columns_of(held: Held) -> list[tuple[str, str]]:
    return [(t, c) for t, by in COLUMNS.items() for c in by.get(held, "").split()]


class RemovalStatus(StrEnum):
    REQUESTED = "REQUESTED"
    PREPARED = "PREPARED"  # one platform administrator looked at it and set it going
    SCHEDULED = "SCHEDULED"  # another approved it; the waiting period runs
    DONE = "DONE"
    REFUSED = "REFUSED"
    CANCELLED = "CANCELLED"


OPEN_REMOVAL = (RemovalStatus.REQUESTED, RemovalStatus.PREPARED, RemovalStatus.SCHEDULED)
REMOVAL_TRANSITIONS: dict[RemovalStatus, frozenset[RemovalStatus]] = {
    RemovalStatus.REQUESTED: frozenset(
        {RemovalStatus.PREPARED, RemovalStatus.REFUSED, RemovalStatus.CANCELLED}
    ),
    RemovalStatus.PREPARED: frozenset(
        {RemovalStatus.SCHEDULED, RemovalStatus.REFUSED, RemovalStatus.CANCELLED}
    ),
    RemovalStatus.SCHEDULED: frozenset({RemovalStatus.DONE, RemovalStatus.CANCELLED}),
    RemovalStatus.DONE: frozenset(),
    RemovalStatus.REFUSED: frozenset(),
    RemovalStatus.CANCELLED: frozenset(),
}


class RemovalEventKind(StrEnum):
    REQUESTED = "requested"
    PREPARED = "prepared"
    APPROVED = "approved"
    REFUSED = "refused"
    CANCELLED = "cancelled"
    BLOCKED = "blocked"  # its day came, but something stands in the way
    DONE = "done"


class Blocker(StrEnum):
    MEMBERSHIP = "membership"  # still a member somewhere
    OPEN_WORK = "open_work"  # still named as the owner of something open
    LEGAL_HOLD = "legal_hold"
    PLATFORM_ADMIN = "platform_admin"  # the platform would be left without two, or is one


REMOVED_NAME = "Former user"
REMOVED_DOMAIN = "removed.invalid"
REASON_MIN = 10
REASON_MAX = 2000


def removed_name(code: str) -> str:
    return f"{REMOVED_NAME} {code}"


def removed_address(code: str) -> str:
    return f"former-{code.lower()}@{REMOVED_DOMAIN}"
