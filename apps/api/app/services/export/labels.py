"""Words of the pages inside a data export, in Romanian and English.

The words for statuses and kinds come from the web pages' messages (``values.json``,
written by ``scripts/build_export_labels.py``), so a page and the export agree.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from app.core.i18n import Locale

Words = dict[str, tuple[str, str]]  # Romanian, English

CHAPTERS: Words = {
    "organization": ("Organizația", "The organisation"),
    "audits": ("Auditurile", "The audits"),
    "results": ("Rezultatele auditurilor", "The audits' results"),
    "followed": ("Urmărite de organizație", "Followed by the organisation"),
    "history": ("Istoric", "History"),
}

SECTIONS: Words = {
    "organization": ("Datele organizației", "Organisation details"),
    "members": ("Membri", "Members"),
    "sign_in": ("Conectarea prin contul companiei", "Sign-in with the company account"),
    "assets": ("Active", "Assets"),
    "software": ("Programe instalate", "Installed software"),
    "software_collections": ("Inventarieri de programe", "Software collections"),
    "domains": ("Domenii verificate", "Verified domains"),
    "ip_ranges": ("Intervale de adrese IP", "IP ranges"),
    "agents": ("Agenți locali", "Local agents"),
    "agent_enrolments": ("Înscrieri de agenți", "Agent enrolments"),
    "retention": ("Păstrarea datelor", "Data retention"),
    "audits": ("Audituri", "Audits"),
    "team": ("Echipele de audit", "Audit teams"),
    "team_history": ("Istoricul echipelor", "Team history"),
    "scope_versions": ("Domeniile auditurilor", "Audit scopes"),
    "authorizations": ("Autorizări", "Authorizations"),
    "test_approvals": ("Aprobări de teste", "Test approvals"),
    "calendar": ("Calendar", "Calendar"),
    "tasks": ("Sarcini", "Tasks"),
    "requests": ("Cereri de documente", "Document requests"),
    "messages": ("Conversații", "Conversations"),
    "questionnaires": ("Chestionare", "Questionnaires"),
    "answers": ("Răspunsuri la chestionare", "Questionnaire answers"),
    "shared_documents": ("Documente partajate cu auditurile", "Documents shared with audits"),
    "tests_run": ("Teste tehnice", "Technical tests"),
    "test_stops": ("Opriri de urgență", "Emergency stops"),
    "findings": ("Constatări", "Findings"),
    "vulnerabilities": ("Vulnerabilități", "Vulnerabilities"),
    "vulnerability_exceptions": ("Excepții la vulnerabilități", "Vulnerability exceptions"),
    "contestations": ("Contestații", "Contestations"),
    "risk_registers": ("Registrele de riscuri ale auditurilor", "The audits' risk registers"),
    "risks": ("Riscurile din audituri", "Risks from audits"),
    "reports": ("Rapoarte publicate", "Published reports"),
    "compliance": ("Concluzii de conformitate", "Compliance conclusions"),
    "control_lists": ("Listele proprii de controale", "Own control lists"),
    "client_risks": ("Riscurile organizației", "The organisation's risks"),
    "client_fixes": ("Probleme de remediat", "Problems to fix"),
    "library": ("Biblioteca de documente", "Document library"),
    "audit_history": ("Istoricul auditurilor", "Audit history"),
    "audit_log": ("Jurnalul organizației", "The organisation's log"),
}

FIELDS: Words = {
    "about": ("Despre", "About"),
    "action": ("Acțiune", "Action"),
    "active": ("Activ", "Active"),
    "agent_log_centralization": ("Jurnalele agenților trimise", "Agent logs sent"),
    "answer": ("Răspuns", "Answer"),
    "answered": ("Răspunse", "Answered"),
    "approved_at": ("Aprobat la", "Approved at"),
    "approved_by": ("Aprobat de", "Approved by"),
    "assessed_at": ("Evaluat la", "Assessed at"),
    "asset": ("Activ", "Asset"),
    "assets": ("Active", "Assets"),
    "assignee": ("Responsabil", "Assignee"),
    "audit": ("Audit", "Audit"),
    "author": ("Autor", "Author"),
    "by": ("De", "By"),
    "cidr": ("Interval", "Range"),
    "classification": ("Clasificare", "Classification"),
    "completed_at": ("Încheiat la", "Completed at"),
    "control": ("Control", "Control"),
    "controls": ("Controale", "Controls"),
    "conversation": ("Conversație", "Conversation"),
    "country_code": ("Țara", "Country"),
    "created_at": ("Creat la", "Created at"),
    "created_by": ("Creat de", "Created by"),
    "criticality": ("Criticitate", "Criticality"),
    "cve": ("CVE", "CVE"),
    "cvss": ("CVSS", "CVSS"),
    "decided_at": ("Decis la", "Decided at"),
    "decided_by": ("Decis de", "Decided by"),
    "decision": ("Decizie", "Decision"),
    "description": ("Descriere", "Description"),
    "details": ("Detalii", "Details"),
    "document": ("Document", "Document"),
    "domain": ("Domeniu", "Domain"),
    "domains": ("Domenii", "Domains"),
    "due_date": ("Termen", "Due date"),
    "email": ("E-mail", "E-mail"),
    "end_date": ("Sfârșit", "End"),
    "ends_at": ("Sfârșit", "End"),
    "ends_on": ("Până la", "Until"),
    "environment": ("Mediu", "Environment"),
    "exclusions": ("Excluderi", "Exclusions"),
    "expires_at": ("Expiră la", "Expires at"),
    "expires_on": ("Expiră la", "Expires on"),
    "expiry_date": ("Expiră la", "Expires on"),
    "file": ("Fișier", "File"),
    "files": ("Fișiere", "Files"),
    "finished_at": ("Terminat la", "Finished at"),
    "firm": ("Firma de audit", "Audit firm"),
    "first_seen_at": ("Prima apariție", "First seen"),
    "framework": ("Cadru", "Framework"),
    "grounds": ("Motiv", "Grounds"),
    "hostname": ("Nume gazdă", "Host name"),
    "imported_at": ("Importat la", "Imported at"),
    "inherent": ("Nivel inerent", "Inherent level"),
    "ip_address": ("Adresa IP", "IP address"),
    "issuer": ("Furnizorul de identitate", "Identity provider"),
    "joined_at": ("Membru din", "Member since"),
    "kev_listed": ("Exploatată în practică (KEV)", "Exploited in practice (KEV)"),
    "language": ("Limba", "Language"),
    "last_seen_at": ("Ultima apariție", "Last seen"),
    "last_verified_at": ("Verificat la", "Verified at"),
    "lead_auditor": ("Auditor coordonator", "Lead auditor"),
    "legal_holds": ("Blocări legale", "Legal holds"),
    "level": ("Nivel", "Level"),
    "lifted_at": ("Ridicată la", "Lifted at"),
    "location": ("Loc", "Place"),
    "measure": ("Măsură", "Measure"),
    "members": ("Membri", "Members"),
    "message": ("Mesaj", "Message"),
    "methodology": ("Metodologie", "Methodology"),
    "mfa_enabled": ("Autentificare în doi pași", "Two-step sign-in"),
    "name": ("Nume", "Name"),
    "network": ("Rețea", "Network"),
    "networks": ("Rețele", "Networks"),
    "note": ("Notă", "Note"),
    "number": ("Număr", "Number"),
    "objectives": ("Obiective", "Objectives"),
    "observed_at": ("Observat la", "Observed at"),
    "os_info": ("Sistem de operare", "Operating system"),
    "outcome": ("Rezultat", "Outcome"),
    "owner": ("Responsabil", "Owner"),
    "priority": ("Prioritate", "Priority"),
    "product": ("Produs", "Product"),
    "published_at": ("Publicat la", "Published at"),
    "publisher": ("Editor", "Publisher"),
    "question": ("Întrebare", "Question"),
    "questionnaire": ("Chestionar", "Questionnaire"),
    "questions": ("Întrebări", "Questions"),
    "reason": ("Motiv", "Reason"),
    "received_at": ("Primit la", "Received at"),
    "recommendation": ("Recomandare", "Recommendation"),
    "reference": ("Referință", "Reference"),
    "requested_by": ("Cerut de", "Requested by"),
    "required": ("Obligatorie", "Required"),
    "residual": ("Nivel rezidual", "Residual level"),
    "response": ("Răspuns", "Response"),
    "responsibilities": ("Responsabilități", "Responsibilities"),
    "retention_policies": ("Politici de păstrare", "Retention policies"),
    "retired_at": ("Retras la", "Retired at"),
    "review": ("Verificare", "Review"),
    "review_date": ("De revizuit la", "Review date"),
    "revoked_at": ("Revocat la", "Revoked at"),
    "risk_level": ("Nivel de risc", "Risk level"),
    "role": ("Rol", "Role"),
    "scope": ("Acoperire", "Scope"),
    "sent_at": ("Trimis la", "Sent at"),
    "severity": ("Severitate", "Severity"),
    "shared_at": ("Partajat la", "Shared at"),
    "signatory": ("Semnatar", "Signatory"),
    "since": ("Din", "Since"),
    "slug": ("Identificator scurt", "Short identifier"),
    "source": ("Sursă", "Source"),
    "start_date": ("Început", "Start"),
    "starts_at": ("Început", "Start"),
    "starts_on": ("De la", "From"),
    "statement": ("Declarație", "Statement"),
    "status": ("Stare", "Status"),
    "systems": ("Sisteme", "Systems"),
    "target": ("Țintă", "Target"),
    "test": ("Test", "Test"),
    "title": ("Titlu", "Title"),
    "treatment": ("Tratare", "Treatment"),
    "type": ("Tip", "Type"),
    "upcoming_disposals": ("Fișiere cu termen apropiat", "Files due soon"),
    "used_at": ("Folosit la", "Used at"),
    "valid_from": ("Valabil de la", "Valid from"),
    "valid_until": ("Valabil până la", "Valid until"),
    "vendor": ("Producător", "Vendor"),
    "verification_status": ("Verificare", "Verification"),
    "verified_at": ("Verificat la", "Verified at"),
    "version": ("Versiune", "Version"),
    "when": ("Când", "When"),
}

FILE_STATUS: Words = {
    "included": ("inclus", "included"),
    "disposed": (
        "eliminat la sfârșitul perioadei de păstrare",
        "disposed of at the end of its retention period",
    ),
    "not_scanned": (
        "în carantină, neverificat de antivirus",
        "in quarantine, not scanned by the antivirus",
    ),
    "infected": ("infectat, refuzat de antivirus", "infected, refused by the antivirus"),
    "missing": ("lipsește din depozit", "missing from the store"),
    "altered": (
        "conținut diferit de cel înregistrat, neinclus",
        "content differs from what was recorded, not included",
    ),
}

TEXT: Words = {
    "title": ("Datele organizației {name}", "Data of {name}"),
    "taken": (
        "Imagine a datelor la {at} (UTC). Cerută de {by}.",
        "Picture of the data at {at} (UTC). Requested by {by}.",
    ),
    "confidential": (
        "Conține date confidențiale și date personale. Arhiva nu are parolă: din "
        "momentul descărcării, organizația răspunde de protejarea ei.",
        "Contains confidential and personal data. The archive has no password: once "
        "downloaded, protecting it is the organisation's responsibility.",
    ),
    "contents": ("Conținut", "Contents"),
    "section": ("Secțiune", "Section"),
    "records": ("Înregistrări", "Records"),
    "formats": ("Formate", "Formats"),
    "table": ("tabel (CSV)", "table (CSV)"),
    "data": ("date complete (JSON)", "full data (JSON)"),
    "files_title": ("Fișiere", "Files"),
    "files_intro": (
        "Fișiere incluse: {included}. Neincluse: {left}. Pentru cele neincluse se arată motivul.",
        "Files included: {included}. Not included: {left}. The reason is shown for those not "
        "included.",
    ),
    "part": ("Partea", "Part"),
    "size": ("Dimensiune", "Size"),
    "sha256": ("Suma SHA-256", "SHA-256 sum"),
    "parts": (
        "Arhiva are {n} părți. Dezarhivați-le pe toate în același folder.",
        "The archive has {n} parts. Extract them all into the same folder.",
    ),
    "check_title": ("Cum se verifică", "How to check it"),
    "check": (
        "SHA256SUMS conține suma fiecărui fișier. După dezarhivare, în folderul comun: "
        "«sha256sum -c SHA256SUMS» (Linux), «shasum -a 256 -c SHA256SUMS» (macOS) sau "
        "«Get-FileHash» pentru fiecare fișier (Windows). Sumele arhivelor sunt pe pagina "
        "„Datele noastre” din platformă.",
        "SHA256SUMS holds the sum of every file. After extracting, in the common folder: "
        "“sha256sum -c SHA256SUMS” (Linux), “shasum -a 256 -c SHA256SUMS” (macOS) or "
        "“Get-FileHash” for each file (Windows). The sums of the archives themselves are "
        "on the platform's “Our data” page.",
    ),
    "not_included_title": ("Ce nu este inclus", "What is not included"),
    "not_included": (
        "Exportul conține ce vede organizația în paginile ei. Nu conține parole, coduri, "
        "chei, tokenuri sau secrete, notificările și preferințele personale, datele "
        "publice (catalogul de vulnerabilități) și documentele interne de lucru ale firmei "
        "de audit, printre care dovezile tehnice brute.",
        "The export contains what the organisation sees on its pages. It does not contain "
        "passwords, codes, keys, tokens or secrets, personal notifications and "
        "preferences, public data (the vulnerability catalogue) or the audit firm's "
        "internal working material, raw technical evidence included.",
    ),
    "page_note": (
        "Tabelul arată câmpurile principale. Toate câmpurile sunt în fișierele CSV și JSON.",
        "The table shows the main fields. All fields are in the CSV and JSON files.",
    ),
    "page_of": ("Pagina {n} din {total}", "Page {n} of {total}"),
    "back": ("Înapoi la conținut", "Back to the contents"),
    "empty": ("Nicio înregistrare.", "No records."),
    "yes": ("da", "yes"),
    "no": ("nu", "no"),
    "none": ("—", "—"),
}


@lru_cache
def _values() -> dict[str, dict[str, dict[str, str]]]:
    data: dict[str, dict[str, dict[str, str]]] = json.loads(
        (Path(__file__).parent / "values.json").read_text(encoding="utf-8")
    )
    return data


def word(words: Words, key: str, lang: Locale, **values: object) -> str:
    text = words[key][0 if lang == "ro" else 1]
    return text.format(**values) if values else text


def value(group: str, key: str, lang: Locale) -> str:
    """The word for a status; an unknown one is shown as it is, never dropped."""
    found = _values().get(group, {}).get(key)
    return found[lang] if found else key
