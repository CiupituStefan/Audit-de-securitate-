"""Report texts in Romanian and English (Sprint 06).

Template text only: values come from the snapshot and are never translated.
Placeholders use ``str.format`` with named fields and are filled with plain values;
the renderers escape everything afterwards.
"""

from __future__ import annotations

from typing import Any

TEXT: dict[str, dict[str, str]] = {
    # document
    "kind.executive": {"ro": "Raport executiv", "en": "Executive report"},
    "kind.technical": {"ro": "Raport tehnic", "en": "Technical report"},
    "kind.compliance": {"ro": "Raport de conformitate", "en": "Compliance report"},
    "kind.evidence_annex": {"ro": "Anexa dovezilor", "en": "Evidence annex"},
    "mark.draft": {"ro": "CIORNĂ", "en": "DRAFT"},
    "mark.final": {"ro": "FINAL", "en": "FINAL"},
    "confidential": {"ro": "Confidențial", "en": "Confidential"},
    "page": {"ro": "Pagina {n} din {total}", "en": "Page {n} of {total}"},
    "toc": {"ro": "Cuprins", "en": "Contents"},
    "none": {"ro": "—", "en": "—"},
    "yes": {"ro": "da", "en": "yes"},
    "no": {"ro": "nu", "en": "no"},
    "unknown": {"ro": "necunoscut", "en": "unknown"},
    "not_set": {"ro": "nespecificat", "en": "not specified"},
    # document control
    "sec.control": {"ro": "Controlul documentului", "en": "Document control"},
    "ctl.report_id": {"ro": "Identificator raport", "en": "Report identifier"},
    "ctl.version": {"ro": "Versiune", "en": "Version"},
    "ctl.version_id": {"ro": "Identificator versiune", "en": "Version identifier"},
    "ctl.previous": {"ro": "Versiunea precedentă", "en": "Previous version"},
    "ctl.reason": {"ro": "Motivul versiunii", "en": "Reason for this version"},
    "ctl.status": {"ro": "Stare", "en": "Status"},
    "ctl.audit": {"ro": "Audit", "en": "Audit"},
    "ctl.template": {"ro": "Șablon", "en": "Template"},
    "ctl.risk_model": {"ro": "Model intern de risc", "en": "Internal risk model"},
    "ctl.generated": {"ro": "Generat la", "en": "Generated at"},
    "ctl.dataset": {"ro": "Set de date (SHA-256 snapshot)", "en": "Data set (snapshot SHA-256)"},
    "ctl.author": {"ro": "Autor", "en": "Author"},
    "ctl.auditor_review": {"ro": "Revizuire auditor", "en": "Auditor review"},
    "ctl.approver": {"ro": "Aprobat de", "en": "Approved by"},
    "ctl.language": {"ro": "Limba", "en": "Language"},
    "ctl.draft_notice": {
        "ro": "Document de lucru, neaprobat. Nu poate fi folosit ca raport final.",
        "en": "Working document, not approved. It cannot be used as a final report.",
    },
    # identification
    "sec.identification": {"ro": "Identificarea auditului", "en": "Audit identification"},
    "id.reference": {"ro": "Referință", "en": "Reference"},
    "id.title": {"ro": "Titlu", "en": "Title"},
    "id.client": {"ro": "Organizația auditată", "en": "Audited organisation"},
    "id.provider": {"ro": "Furnizorul auditului", "en": "Audit provider"},
    "id.lead": {"ro": "Auditor coordonator", "en": "Lead auditor"},
    "id.period": {"ro": "Perioada", "en": "Period"},
    "id.audit_status": {"ro": "Starea auditului", "en": "Audit status"},
    "sec.scope": {"ro": "Domeniul auditului", "en": "Audit scope"},
    "scope.none": {
        "ro": "Nu există o versiune aprobată a domeniului. Rezultatele nu pot fi raportate "
        "față de un domeniu aprobat.",
        "en": "There is no approved scope version. Results cannot be reported against an "
        "approved scope.",
    },
    "scope.version": {"ro": "Versiunea domeniului aprobat", "en": "Approved scope version"},
    "scope.objectives": {"ro": "Obiective", "en": "Objectives"},
    "scope.systems": {"ro": "Sisteme", "en": "Systems"},
    "scope.domains": {"ro": "Domenii", "en": "Domains"},
    "scope.networks": {"ro": "Rețele", "en": "Networks"},
    "scope.cloud": {"ro": "Servicii cloud", "en": "Cloud services"},
    "scope.exclusions": {"ro": "Excluderi", "en": "Exclusions"},
    "scope.frameworks": {"ro": "Cadre de referință", "en": "Reference frameworks"},
    "scope.approved": {"ro": "Aprobat de client", "en": "Approved by the client"},
    "scope.authorizations": {"ro": "Autorizări", "en": "Authorizations"},
    # executive
    "sec.summary": {"ro": "Rezumat executiv", "en": "Executive summary"},
    "summary.missing": {
        "ro": "Rezumatul executiv nu a fost redactat de auditor.",
        "en": "The executive summary has not been written by the auditor.",
    },
    "sec.overall": {
        "ro": "Nivelul general de risc și metodologia",
        "en": "Overall risk level and methodology",
    },
    "overall.level": {
        "ro": "Cel mai ridicat nivel intern de risc dintre vulnerabilitățile confirmate: {level}.",
        "en": "Highest internal risk level among confirmed vulnerabilities: {level}.",
    },
    "overall.none": {
        "ro": "Nivel general nedeterminat: nu există vulnerabilități confirmate cu o evaluare "
        "de risc. Aceasta nu demonstrează absența vulnerabilităților (vezi limitările).",
        "en": "Overall level not determined: no confirmed vulnerability has a risk "
        "assessment. This does not demonstrate the absence of vulnerabilities (see the "
        "limitations).",
    },
    "overall.unknown": {
        "ro": "Vulnerabilități confirmate cu risc UNKNOWN sau INSUFFICIENT_DATA ori fără "
        "evaluare: {n}. Ele nu sunt incluse în nivelul de mai sus și necesită date suplimentare.",
        "en": "Confirmed vulnerabilities with UNKNOWN or INSUFFICIENT_DATA risk or no "
        "assessment: {n}. They are not reflected in the level above and need more data.",
    },
    "overall.method": {
        "ro": "Metodologie: modelul intern de risc cyberaudit-risk versiunea {version} "
        "combină scorul CVSS publicat (NVD), contextul activului, EPSS (FIRST) și statutul KEV "
        "(CISA). Modelul este validat metodologic, nu calibrat statistic. CVSS, EPSS și scorul "
        "intern sunt mărimi diferite și sunt prezentate separat.",
        "en": "Methodology: the internal risk model cyberaudit-risk version {version} "
        "combines the published CVSS score (NVD), the asset context, EPSS (FIRST) and the KEV "
        "status (CISA). The model is methodologically validated, not statistically "
        "calibrated. CVSS, EPSS and the internal score are different measures and are shown "
        "separately.",
    },
    "overall.distribution": {
        "ro": "Distribuția nivelurilor interne de risc",
        "en": "Distribution of internal risk levels",
    },
    "sec.critical": {"ro": "Riscuri critice și ridicate", "en": "Critical and high risks"},
    "critical.none": {
        "ro": "Nicio vulnerabilitate confirmată cu risc intern CRITICAL sau HIGH.",
        "en": "No confirmed vulnerability with internal risk CRITICAL or HIGH.",
    },
    "sec.deficiencies": {"ro": "Principalele deficiențe", "en": "Main deficiencies"},
    "deficiencies.none": {
        "ro": "Nicio constatare tehnică confirmată de severitate ridicată sau critică și niciun "
        "control evaluat ca neconform.",
        "en": "No confirmed technical finding of high or critical severity and no control "
        "assessed as non-compliant.",
    },
    "sec.recommendations": {"ro": "Recomandări prioritizate", "en": "Prioritised recommendations"},
    "recommendations.none": {
        "ro": "Nu există recomandări de remediere înregistrate.",
        "en": "No remediation recommendation is recorded.",
    },
    "recommendations.auditor": {"ro": "Recomandările auditorului", "en": "Auditor recommendations"},
    "sec.limitations": {"ro": "Limitări și excluderi", "en": "Limitations and exclusions"},
    "sec.conclusion": {"ro": "Concluzia auditorului", "en": "Auditor's conclusion"},
    "conclusion.missing": {
        "ro": "Concluzia auditorului nu a fost redactată.",
        "en": "The auditor's conclusion has not been written.",
    },
    # limitations (generated)
    "lim.absence": {
        "ro": "Absența unei constatări nu demonstrează absența vulnerabilităților. Rezultatele "
        "reflectă doar verificările, dovezile și perioada descrise în acest raport.",
        "en": "The absence of a finding does not demonstrate the absence of vulnerabilities. "
        "The results reflect only the checks, evidence and period described in this report.",
    },
    "lim.model": {
        "ro": "Modelul intern de risc nu este calibrat statistic; nivelurile sunt orientative "
        "și se interpretează împreună cu justificarea fiecărei evaluări.",
        "en": "The internal risk model is not statistically calibrated; levels are indicative "
        "and must be read with the justification of each assessment.",
    },
    "lim.feed": {
        "ro": "Sursa {source} nu este actualizată (stare: {freshness}). Datele derivate pot fi "
        "depășite.",
        "en": "The {source} source is not up to date (state: {freshness}). Derived data may be "
        "outdated.",
    },
    "lim.epss_stale": {
        "ro": "{n} vulnerabilități au un scor EPSS expirat sau lipsă.",
        "en": "{n} vulnerabilities have a stale or missing EPSS score.",
    },
    "lim.unmapped": {
        "ro": "{n} pachete colectate nu au o mapare CPE (distro-cpe-map {map}) și nu au fost "
        "corelate cu vulnerabilități; {m} înregistrări software declarate nu au CPE. Pentru "
        "acestea nu se poate trage nicio concluzie privind vulnerabilitățile.",
        "en": "{n} collected packages have no CPE mapping (distro-cpe-map {map}) and were not "
        "correlated with vulnerabilities; {m} declared software records have no CPE. No "
        "conclusion about vulnerabilities can be drawn for them.",
    },
    "lim.unconfirmed": {
        "ro": "{n} constatări sau potriviri nu sunt confirmate (detectate, potențiale, "
        "ambigue sau care necesită revizuire). Ele nu sunt prezentate drept vulnerabilități "
        "confirmate.",
        "en": "{n} findings or matches are not confirmed (detected, potential, ambiguous or "
        "requiring review). They are not presented as confirmed vulnerabilities.",
    },
    "lim.evidence_incomplete": {
        "ro": "{n} verificări tehnice nu au produs un rezultat complet (eșuat, incomplet, "
        "indisponibil sau necunoscut).",
        "en": "{n} technical checks did not produce a complete result (failed, incomplete, "
        "unavailable or unknown).",
    },
    "lim.compliance_incomplete": {
        "ro": "Cadrul {name} este încărcat incomplet în catalogul de controale: {note}",
        "en": "The {name} framework is only partly loaded in the control catalogue: {note}",
    },
    "lim.compliance_partial": {
        "ro": "Lista de controale {name} nu a fost declarată completă de cel care a importat-o.",
        "en": "The list of controls {name} was not declared complete by whoever imported it.",
    },
    "lim.scope_text": {
        "ro": "Limitări declarate în domeniu: {text}",
        "en": "Limitations stated in the scope: {text}",
    },
    "lim.exclusions": {"ro": "Excluderi din domeniu: {items}", "en": "Scope exclusions: {items}"},
    "lim.auditor": {
        "ro": "Limitări adăugate de auditor: {text}",
        "en": "Limitations added by the auditor: {text}",
    },
    "lim.exceptions": {
        "ro": "Excepțiile de risc nu reduc scorul intern; sunt prezentate lângă scor.",
        "en": "Risk exceptions do not reduce the internal score; they are shown next to it.",
    },
    # technical
    "sec.assets": {"ro": "Active evaluate", "en": "Assessed assets"},
    "assets.none": {
        "ro": "Niciun activ asociat auditului.",
        "en": "No asset is associated with the audit.",
    },
    "sec.methods": {"ro": "Metode de evaluare", "en": "Assessment methods"},
    "methods.none": {
        "ro": "Nu a fost colectată nicio dovadă tehnică automată.",
        "en": "No automated technical evidence was collected.",
    },
    "sec.results": {"ro": "Rezultate tehnice confirmate", "en": "Confirmed technical results"},
    "results.none": {
        "ro": "Nicio constatare tehnică confirmată. Aceasta nu demonstrează absența "
        "vulnerabilităților.",
        "en": "No confirmed technical finding. This does not demonstrate the absence of "
        "vulnerabilities.",
    },
    "sec.vulns": {
        "ro": "Vulnerabilități și CVE confirmate",
        "en": "Confirmed vulnerabilities and CVEs",
    },
    "vulns.none": {
        "ro": "Nicio vulnerabilitate confirmată. Aceasta nu demonstrează absența "
        "vulnerabilităților.",
        "en": "No confirmed vulnerability. This does not demonstrate the absence of "
        "vulnerabilities.",
    },
    "vulns.scores_note": {
        "ro": "CVSS = scorul de bază publicat de NVD; EPSS = probabilitatea de exploatare "
        "estimată de FIRST; Risc intern = modelul cyberaudit-risk. Cele trei nu se compară "
        "între ele.",
        "en": "CVSS = base score published by NVD; EPSS = exploitation probability estimated "
        "by FIRST; Internal risk = the cyberaudit-risk model. The three are not comparable.",
    },
    "sec.unconfirmed": {
        "ro": "Constatări potențiale, ambigue și care necesită revizuire",
        "en": "Potential, ambiguous and review-pending findings",
    },
    "unconfirmed.note": {
        "ro": "Elementele de mai jos NU sunt vulnerabilități confirmate. Fiecare are decizia "
        "auditorului pentru acest raport.",
        "en": "The items below are NOT confirmed vulnerabilities. Each carries the auditor's "
        "decision for this report.",
    },
    "unconfirmed.none": {"ro": "Niciun element neconfirmat.", "en": "No unconfirmed item."},
    "sec.false_positives": {
        "ro": "Rezultate fals pozitive și excepții",
        "en": "False positives and exceptions",
    },
    "fp.none": {"ro": "Niciun rezultat fals pozitiv.", "en": "No false positive."},
    "exc.none": {"ro": "Nicio excepție de risc.", "en": "No risk exception."},
    "exc.title": {
        "ro": "Excepții de risc (scorul nu este redus)",
        "en": "Risk exceptions (the score is not reduced)",
    },
    "excluded.title": {"ro": "Elemente excluse de auditor", "en": "Items excluded by the auditor"},
    "sec.evidence": {"ro": "Dovezi și proveniența lor", "en": "Evidence and provenance"},
    "evidence.summary": {
        "ro": "{n} dovezi tehnice colectate; detaliile complete sunt în anexa dovezilor.",
        "en": "{n} technical evidence items collected; full details are in the evidence annex.",
    },
    "sec.tech_recommendations": {"ro": "Recomandări tehnice", "en": "Technical recommendations"},
    "sec.remediation": {"ro": "Remediere și retestare", "en": "Remediation and retesting"},
    "remediation.none": {
        "ro": "Nicio acțiune de remediere sau retestare înregistrată.",
        "en": "No remediation or retest recorded.",
    },
    "sec.tech_limitations": {"ro": "Limitări tehnice", "en": "Technical limitations"},
    # compliance
    "sec.frameworks": {"ro": "Cadre de referință evaluate", "en": "Assessed reference frameworks"},
    "frameworks.none": {
        "ro": "Niciun cadru de referință în domeniul aprobat și nicio evaluare de control.",
        "en": "No reference framework in the approved scope and no control assessment.",
    },
    "compliance.disclaimer": {
        "ro": "Această evaluare nu constituie o certificare ISO, o opinie juridică privind "
        "conformitatea GDPR și nici o declarație de conformitate NIS2. Stările sunt evaluări "
        "ale auditorului, bazate pe dovezile indicate.",
        "en": "This assessment is not an ISO certification, a legal opinion on GDPR "
        "compliance or a statement of NIS2 compliance. Statuses are the auditor's evaluations "
        "based on the evidence referenced.",
    },
    "sec.controls": {"ro": "Controale evaluate", "en": "Assessed controls"},
    "sec.compliance_deficiencies": {
        "ro": "Deficiențe de conformitate",
        "en": "Compliance deficiencies",
    },
    "compliance.no_deficiencies": {
        "ro": "Niciun control evaluat ca neconform, parțial conform sau cu dovezi insuficiente.",
        "en": "No control assessed as non-compliant, partially compliant or with insufficient "
        "evidence.",
    },
    "sec.compliance_recommendations": {
        "ro": "Recomandări de conformitate",
        "en": "Compliance recommendations",
    },
    "sec.not_applicable": {
        "ro": "Controale neaplicabile și motivele",
        "en": "Controls not applicable and reasons",
    },
    "na.none": {
        "ro": "Niciun control marcat neaplicabil.",
        "en": "No control marked not applicable.",
    },
    "sec.interpretation": {
        "ro": "Cerințe care necesită interpretare umană",
        "en": "Requirements that need human interpretation",
    },
    "interpretation.text": {
        "ro": "Cadrul {name} conține cerințe juridice sau licențiate. Evaluarea lor necesită "
        "interpretarea unui specialist; platforma nu stabilește automat conformitatea.",
        "en": "The {name} framework contains legal or licensed requirements. Assessing them "
        "needs a specialist's interpretation; the platform never decides compliance "
        "automatically.",
    },
    "interpretation.none": {
        "ro": "Niciun cadru din această categorie.",
        "en": "No framework in this category.",
    },
    "title.not_reproduced": {
        "ro": "(text nereprodus — standard licențiat)",
        "en": "(text not reproduced — licensed standard)",
    },
    # information provided by the client (Sprint 08)
    "sec.client_information": {
        "ro": "Informații furnizate de client (chestionare)",
        "en": "Information provided by the client (questionnaires)",
    },
    "client_info.disclaimer": {
        "ro": "Răspunsurile de mai jos au fost furnizate de client. Nu sunt dovezi verificate "
        "și nu stabilesc conformitatea; coloana „Revizuire” arată decizia auditorului pentru "
        "fiecare răspuns, iar evaluarea controalelor rămâne cea din secțiunile de mai sus.",
        "en": "The answers below were provided by the client. They are not verified evidence "
        'and do not establish compliance; the "Review" column shows the auditor\'s decision on '
        "each answer, and the control assessment is the one in the sections above.",
    },
    "client_info.none": {
        "ro": "Niciun chestionar trimis de client.",
        "en": "No questionnaire submitted by the client.",
    },
    "client_info.questionnaire": {
        "ro": "{label} — {title} (versiunea {version} a șablonului; {status})",
        "en": "{label} — {title} (template version {version}; {status})",
    },
    "client_info.no_answer": {"ro": "fără răspuns", "en": "no answer"},
    "client_info.yes": {"ro": "Da", "en": "Yes"},
    "client_info.no": {"ro": "Nu", "en": "No"},
    "client_info.na": {"ro": "Nu se aplică", "en": "Not applicable"},
    "client_info.status.SUBMITTED": {"ro": "trimis, nerevizuit", "en": "submitted, not reviewed"},
    "client_info.status.UNDER_REVIEW": {"ro": "în revizuire", "en": "under review"},
    "client_info.status.RETURNED": {
        "ro": "returnat clientului pentru clarificări",
        "en": "returned to the client for clarification",
    },
    "client_info.status.COMPLETED": {"ro": "revizuire încheiată", "en": "review completed"},
    "client_info.review.ACCEPTED": {"ro": "acceptat", "en": "accepted"},
    "client_info.review.CLARIFICATION_NEEDED": {
        "ro": "necesită clarificări",
        "en": "clarification needed",
    },
    "client_info.review.NOT_VERIFIABLE": {"ro": "neverificabil", "en": "not verifiable"},
    "client_info.review.none": {"ro": "nerevizuit", "en": "not reviewed"},
    "col.question": {"ro": "Întrebare", "en": "Question"},
    "col.client_answer": {"ro": "Răspunsul clientului", "en": "Client's answer"},
    "col.review": {"ro": "Revizuire", "en": "Review"},
    "col.controls": {"ro": "Controale", "en": "Controls"},
    # organisational risk register (Sprint 09)
    "kind.risk_register": {"ro": "Registrul de riscuri", "en": "Risk register"},
    "sec.risk_methodology": {
        "ro": "Metodologia de evaluare a riscurilor",
        "en": "Risk assessment methodology",
    },
    "sec.risk_heatmap": {"ro": "Harta riscurilor", "en": "Risk heat map"},
    "sec.risks": {"ro": "Riscuri identificate", "en": "Identified risks"},
    "sec.risk_treatment": {"ro": "Tratarea riscurilor", "en": "Risk treatment"},
    "sec.risk_summary": {"ro": "Riscuri organizaționale", "en": "Organisational risks"},
    # Sprint 14: risks carried over from the client's list
    "sec.risk_carried": {
        "ro": "Riscuri urmărite din audituri anterioare",
        "en": "Risks followed from earlier audits",
    },
    "risk.carried.note": {
        "ro": "Riscurile de mai jos au mai fost evaluate. Se compară numai cele patru "
        "niveluri, nu probabilitățile sau impactul: metodologiile pot diferi. Ce a declarat "
        "clientul între audituri nu a fost verificat înaintea acestui audit.",
        "en": "The risks below were assessed before. Only the four levels are compared, not "
        "likelihood or impact: the methodologies may differ. What the client declared "
        "between audits was not verified before this audit.",
    },
    "risk.carried.none": {
        "ro": "Niciun risc preluat dintr-un audit anterior.",
        "en": "No risk was carried over from an earlier audit.",
    },
    "risk.carried.nothing": {"ro": "nimic declarat", "en": "nothing declared"},
    "risk.change.lower": {"ro": "mai scăzut", "en": "lower"},
    "risk.change.same": {"ro": "la fel", "en": "the same"},
    "risk.change.higher": {"ro": "mai ridicat", "en": "higher"},
    "risk.declared.progress": {"ro": "progres", "en": "progress"},
    "risk.declared.due_date": {"ro": "termen nou propus", "en": "new date proposed"},
    "risk.declared.done": {"ro": "tratare declarată încheiată", "en": "treatment declared done"},
    "risk.declared.reopen": {"ro": "tratare reluată", "en": "treatment resumed"},
    "col.earlier_level": {"ro": "Nivel anterior", "en": "Earlier level"},
    "col.level_now": {"ro": "Nivel în acest audit", "en": "Level in this audit"},
    "col.declared": {"ro": "Declarat de client", "en": "Declared by the client"},
    "risk.disclaimer": {
        "ro": "Probabilitatea și impactul fiecărui risc au fost alese de auditor, iar nivelul "
        "este citit din matricea metodologiei de mai jos. Sursele (vulnerabilități, "
        "neconformități, răspunsuri ale clientului) sunt dovezi asociate; nu au stabilit "
        "automat niciun nivel, tratament sau acceptare.",
        "en": "The likelihood and impact of each risk were chosen by the auditor, and the level "
        "is read from the methodology matrix below. Sources (vulnerabilities, compliance gaps, "
        "client answers) are linked evidence; they set no level, treatment or acceptance "
        "automatically.",
    },
    "risk.no_register": {
        "ro": "Auditul nu are un registru de riscuri.",
        "en": "The audit has no risk register.",
    },
    "risk.no_risks": {"ro": "Niciun risc evaluat.", "en": "No assessed risk."},
    "risk.methodology": {
        "ro": "{title} — versiunea {version} (SHA-256 {sha})",
        "en": "{title} — version {version} (SHA-256 {sha})",
    },
    "risk.threshold": {
        "ro": "Prag de acceptare fără aprobare independentă: {level}",
        "en": "Acceptance threshold without independent approval: {level}",
    },
    "risk.map.inherent": {"ro": "Risc inerent", "en": "Inherent risk"},
    "risk.map.residual": {"ro": "Risc rezidual", "en": "Residual risk"},
    "risk.map.axis": {
        "ro": "Rânduri: probabilitate; coloane: impact; celulă: nivel (număr de riscuri).",
        "en": "Rows: likelihood; columns: impact; cell: level (number of risks).",
    },
    "risk.level.low": {"ro": "scăzut", "en": "low"},
    "risk.level.medium": {"ro": "mediu", "en": "medium"},
    "risk.level.high": {"ro": "ridicat", "en": "high"},
    "risk.level.critical": {"ro": "critic", "en": "critical"},
    "risk.status.ASSESSED": {"ro": "evaluat", "en": "assessed"},
    "risk.status.TREATMENT_PLANNED": {"ro": "tratare planificată", "en": "treatment planned"},
    "risk.status.IN_TREATMENT": {"ro": "în tratare", "en": "in treatment"},
    "risk.status.MONITORED": {"ro": "monitorizat", "en": "monitored"},
    "risk.status.ACCEPTED": {"ro": "acceptat", "en": "accepted"},
    "risk.status.CLOSED": {"ro": "închis", "en": "closed"},
    "risk.treatment.mitigate": {"ro": "reducere", "en": "mitigate"},
    "risk.treatment.transfer": {"ro": "transfer", "en": "transfer"},
    "risk.treatment.avoid": {"ro": "evitare", "en": "avoid"},
    "risk.treatment.accept": {"ro": "acceptare", "en": "accept"},
    "risk.counts": {
        "ro": "Riscuri deschise: {critical} critice, {high} ridicate, {medium} medii, "
        "{low} scăzute.",
        "en": "Open risks: {critical} critical, {high} high, {medium} medium, {low} low.",
    },
    # Sprint 16: problems of earlier audits, verified by this one
    "sec.earlier_problems": {
        "ro": "Probleme din audituri anterioare",
        "en": "Problems from earlier audits",
    },
    "earlier.disclaimer": {
        "ro": "Clientul a arătat acestui audit probleme constatate în audituri anterioare. "
        "Severitatea este cea stabilită atunci; rezultatul verificării este al acestui audit.",
        "en": "The client showed this audit problems found in earlier audits. The severity is "
        "the one set then; the result of the verification is this audit's.",
    },
    "earlier.none": {
        "ro": "Clientul nu a arătat acestui audit nicio problemă anterioară.",
        "en": "The client showed this audit no earlier problem.",
    },
    "earlier.col.problem": {"ro": "Problemă", "en": "Problem"},
    "earlier.col.severity": {"ro": "Severitate la constatare", "en": "Severity when found"},
    "earlier.col.result": {"ro": "Rezultatul verificării", "en": "Verification result"},
    "earlier.col.on": {"ro": "Verificată la", "en": "Verified on"},
    "earlier.note": {"ro": "Observații", "en": "Notes"},
    "earlier.evidence": {"ro": "Dovezi înregistrate", "en": "Evidence recorded"},
    "earlier.result.FIXED": {
        "ro": "remediată, verificat cu dovezi",
        "en": "fixed, verified with evidence",
    },
    "earlier.result.NOT_FIXED": {"ro": "neremediată", "en": "not fixed"},
    "earlier.result.NOT_VERIFIED": {
        "ro": "nu a putut fi verificată",
        "en": "could not be verified",
    },
    "earlier.result.none": {
        "ro": "neverificată în acest audit",
        "en": "not verified in this audit",
    },
    "earlier.severity.critical": {"ro": "critică", "en": "critical"},
    "earlier.severity.high": {"ro": "ridicată", "en": "high"},
    "earlier.severity.medium": {"ro": "medie", "en": "medium"},
    "earlier.severity.low": {"ro": "scăzută", "en": "low"},
    "earlier.severity.info": {"ro": "informativă", "en": "informational"},
    "earlier.severity.none": {"ro": "neevaluată", "en": "not assessed"},
    # Sprint 17: compliance with sources, frameworks not assessed, earlier non-compliances
    "col.list": {"ro": "Lista de controale", "en": "List of controls"},
    "col.assessed": {"ro": "Evaluate", "en": "Assessed"},
    "col.reason": {"ro": "Motiv", "en": "Reason"},
    "col.rests_on": {"ro": "Pe ce se bazează", "en": "What it rests on"},
    "list.platform": {"ro": "a platformei", "en": "the platform's"},
    "list.firm": {"ro": "a firmei de audit", "en": "the audit firm's"},
    "list.client": {"ro": "a clientului", "en": "the client's"},
    "list.assessed": {"ro": "{n} din {total}", "en": "{n} of {total}"},
    "frameworks.none_assessed": {
        "ro": "Niciun cadru de referință nu a fost evaluat.",
        "en": "No reference framework was assessed.",
    },
    "frameworks.not_assessed": {
        "ro": "Cadre din domeniul aprobat care nu au fost evaluate",
        "en": "Frameworks of the approved scope that were not assessed",
    },
    "frameworks.not_assessed_text": {
        "ro": "Acest raport nu conține nicio concluzie despre cadrele de mai jos, deși fac parte "
        "din domeniul aprobat. Lipsa concluziei nu înseamnă conformitate.",
        "en": "This report contains no conclusion on the frameworks below, although they are part "
        "of the approved scope. The absence of a conclusion does not mean compliance.",
    },
    "frameworks.reason.no_list": {
        "ro": "Auditul nu a avut o listă de controale pentru acest cadru.",
        "en": "The audit had no list of controls for this framework.",
    },
    "frameworks.reason.not_assessed": {
        "ro": "Niciun control nu a fost evaluat.",
        "en": "No control was assessed.",
    },
    "sec.control_sources": {
        "ro": "Pe ce se bazează concluziile",
        "en": "What the conclusions rest on",
    },
    "sources.text": {
        "ro": "Sursele notate de auditor la fiecare concluzie. O sursă care între timp a fost "
        "respinsă, retrasă, schimbată sau ștearsă este marcată; concluzia rămâne a auditorului.",
        "en": "The sources the auditor recorded for each conclusion. A source that has since been "
        "rejected, withdrawn, changed or deleted is marked; the conclusion stays the auditor's.",
    },
    "sources.none": {"ro": "Nicio sursă notată.", "en": "No source recorded."},
    "source.none": {"ro": "fără sursă notată", "en": "no source recorded"},
    "source.evidence": {"ro": "Dovadă tehnică", "en": "Technical evidence"},
    "source.document": {"ro": "Document al clientului", "en": "Client document"},
    "source.answer": {"ro": "Răspuns al clientului", "en": "Client answer"},
    "source.observation": {"ro": "Observație a auditorului", "en": "Auditor's observation"},
    "source.method.interview": {"ro": "interviu", "en": "interview"},
    "source.method.inspection": {"ro": "inspecție", "en": "inspection"},
    "source.problem.rejected": {"ro": "respinsă ulterior", "en": "later rejected"},
    "source.problem.withdrawn": {"ro": "retrasă ulterior", "en": "later withdrawn"},
    "source.problem.changed": {"ro": "schimbată ulterior", "en": "later changed"},
    "source.problem.disposed": {
        "ro": "ștearsă ulterior conform regulilor de păstrare",
        "en": "later deleted under the retention rules",
    },
    "sec.earlier_noncompliances": {
        "ro": "Neconformități din audituri anterioare",
        "en": "Non-compliances from earlier audits",
    },
    "earlier_nc.disclaimer": {
        "ro": "Clientul a arătat acestui audit neconformități constatate în audituri anterioare. "
        "Concluzia este cea de atunci; rezultatul verificării este al acestui audit.",
        "en": "The client showed this audit non-compliances found in earlier audits. The "
        "conclusion is the one reached then; the result of the verification is this audit's.",
    },
    "earlier_nc.none": {
        "ro": "Clientul nu a arătat acestui audit nicio neconformitate anterioară.",
        "en": "The client showed this audit no earlier non-compliance.",
    },
    "earlier_nc.col.conclusion": {"ro": "Concluzia anterioară", "en": "Earlier conclusion"},
    # Sprint 11: contestations of findings
    "sec.contestations": {"ro": "Contestații", "en": "Contestations"},
    "contest.disclaimer": {
        "ro": "Clientul poate contesta o constatare confirmată. Echipa de audit răspunde, iar un "
        "revizor independent decide. Poziția clientului este redată așa cum a fost scrisă și "
        "nu reprezintă o concluzie a auditului.",
        "en": "The client may contest a confirmed finding. The audit team responds and an "
        "independent reviewer decides. The client's position is quoted as written and is not "
        "a conclusion of the audit.",
    },
    "contest.none": {
        "ro": "Nicio constatare nu a fost contestată.",
        "en": "No finding was contested.",
    },
    "contest.count": {
        "ro": "Contestații ale constatărilor: {total}, din care admise integral sau parțial: "
        "{upheld}. Detaliile sunt în raportul tehnic.",
        "en": "Contestations of findings: {total}, of which upheld in full or in part: {upheld}. "
        "The details are in the technical report.",
    },
    "contest.col.item": {"ro": "Constatare", "en": "Finding"},
    "contest.col.grounds": {"ro": "Motiv", "en": "Grounds"},
    "contest.col.status": {"ro": "Rezultat", "en": "Outcome"},
    "contest.col.change": {"ro": "Modificare aplicată", "en": "Applied change"},
    "contest.col.decided": {"ro": "Decisă la", "en": "Decided on"},
    "contest.statement": {"ro": "Poziția clientului", "en": "Client's position"},
    "contest.response": {"ro": "Răspunsul echipei de audit", "en": "Audit team's response"},
    "contest.reasoning": {"ro": "Motivarea deciziei", "en": "Reasons for the decision"},
    "contest.grounds.false_positive": {"ro": "fals pozitiv", "en": "false positive"},
    "contest.grounds.out_of_scope": {"ro": "în afara domeniului", "en": "out of scope"},
    "contest.grounds.compensating_control": {
        "ro": "control compensatoriu existent",
        "en": "compensating control in place",
    },
    "contest.grounds.severity": {
        "ro": "severitate sau prioritate prea mare",
        "en": "severity or priority too high",
    },
    "contest.grounds.already_fixed": {
        "ro": "remediată înainte de testare",
        "en": "fixed before the test",
    },
    "contest.grounds.other": {"ro": "alt motiv", "en": "other"},
    "contest.status.OPEN": {"ro": "deschisă", "en": "open"},
    "contest.status.MORE_INFO": {"ro": "se așteaptă dovezi", "en": "evidence requested"},
    "contest.status.RESPONDED": {"ro": "în așteptarea deciziei", "en": "awaiting decision"},
    "contest.status.UPHELD": {"ro": "admisă", "en": "upheld"},
    "contest.status.PARTIALLY_UPHELD": {"ro": "admisă parțial", "en": "partially upheld"},
    "contest.status.DISMISSED": {"ro": "respinsă", "en": "dismissed"},
    "contest.status.WITHDRAWN": {"ro": "retrasă de client", "en": "withdrawn by the client"},
    "contest.change.false_positive": {
        "ro": "eliminată ca fals pozitiv",
        "en": "removed as a false positive",
    },
    "contest.change.out_of_scope": {
        "ro": "eliminată, în afara domeniului",
        "en": "removed, out of scope",
    },
    "contest.change.severity": {"ro": "severitate redusă", "en": "severity lowered"},
    "contest.change.priority": {
        "ro": "prioritatea remedierii redusă",
        "en": "remediation priority lowered",
    },
    "contest.change.exception": {
        "ro": "excepție solicitată (control compensatoriu)",
        "en": "exception requested (compensating control)",
    },
    # Sprint 10: documents of the client library the audit relied on
    "sec.library_documents": {
        "ro": "Documente ale clientului pe care s-a bazat auditul",
        "en": "Client documents the audit relied on",
    },
    "libdoc.disclaimer": {
        "ro": "Documentele sunt furnizate de client din biblioteca sa. Sunt identificate prin "
        "versiune și hash SHA-256; conținutul lor nu este inclus în raport. Un document "
        "informează auditorul și nu stabilește singur un statut, un nivel de risc sau "
        "verdictul.",
        "en": "The documents come from the client's library. They are identified by version "
        "and SHA-256 hash; their content is not included in the report. A document informs "
        "the auditor and never sets a status, a risk level or the verdict by itself.",
    },
    "libdoc.none": {
        "ro": "Niciun document din biblioteca clientului nu a fost partajat cu acest audit.",
        "en": "No document of the client's library was shared with this audit.",
    },
    "libdoc.type.policy": {"ro": "politică", "en": "policy"},
    "libdoc.type.procedure": {"ro": "procedură", "en": "procedure"},
    "libdoc.type.plan": {"ro": "plan", "en": "plan"},
    "libdoc.type.certificate": {"ro": "certificat", "en": "certificate"},
    "libdoc.type.contract": {"ro": "contract", "en": "contract"},
    "libdoc.type.report": {"ro": "raport", "en": "report"},
    "libdoc.type.record": {"ro": "înregistrare", "en": "record"},
    "libdoc.type.other": {"ro": "altul", "en": "other"},
    "libdoc.class.public": {"ro": "public", "en": "public"},
    "libdoc.class.internal": {"ro": "intern", "en": "internal"},
    "libdoc.class.confidential": {"ro": "confidențial", "en": "confidential"},
    "libdoc.class.restricted": {"ro": "restricționat", "en": "restricted"},
    "libdoc.review.accepted": {"ro": "acceptat", "en": "accepted"},
    "libdoc.review.outdated": {"ro": "depășit", "en": "outdated"},
    "libdoc.review.insufficient": {"ro": "insuficient", "en": "insufficient"},
    "libdoc.review.none": {"ro": "nerevizuit", "en": "not reviewed"},
    "col.classification": {"ro": "Clasificare", "en": "Classification"},
    "col.expiry": {"ro": "Expiră", "en": "Expires"},
    "col.org_risk": {"ro": "Risc", "en": "Risk"},
    "col.inherent": {"ro": "Inerent", "en": "Inherent"},
    "col.residual": {"ro": "Rezidual", "en": "Residual"},
    "col.treatment": {"ro": "Tratare", "en": "Treatment"},
    "col.owner": {"ro": "Responsabil", "en": "Owner"},
    "col.risk_status": {"ro": "Status", "en": "Status"},
    "col.sources": {"ro": "Surse", "en": "Sources"},
    "col.likelihood": {"ro": "Probabilitate", "en": "Likelihood"},
    "col.impact": {"ro": "Impact", "en": "Impact"},
    "col.description": {"ro": "Descriere", "en": "Description"},
    "risk.field.threat": {"ro": "Amenințare", "en": "Threat"},
    "risk.field.vulnerability": {"ro": "Vulnerabilitate", "en": "Vulnerability"},
    "risk.field.consequence": {"ro": "Consecință", "en": "Consequence"},
    "risk.field.categories": {"ro": "Categorii de impact", "en": "Impact categories"},
    "risk.field.existing_controls": {"ro": "Controale existente", "en": "Existing controls"},
    "risk.field.plan": {"ro": "Plan de tratare", "en": "Treatment plan"},
    # annex
    "sec.annex": {"ro": "Anexa dovezilor", "en": "Evidence annex"},
    "annex.none": {"ro": "Nicio dovadă tehnică.", "en": "No technical evidence."},
    "sec.documents": {
        "ro": "Documente asociate (metadate)",
        "en": "Associated documents (metadata)",
    },
    "documents.note": {
        "ro": "Documentele încărcate nu sunt incluse în raport; sunt identificate prin hash "
        "SHA-256 și starea scanării antivirus.",
        "en": "Uploaded documents are not embedded in the report; they are identified by "
        "SHA-256 hash and antivirus scan status.",
    },
    "documents.none": {"ro": "Niciun document asociat.", "en": "No associated document."},
    # columns
    "col.asset": {"ro": "Activ", "en": "Asset"},
    "col.type": {"ro": "Tip", "en": "Type"},
    "col.environment": {"ro": "Mediu", "en": "Environment"},
    "col.criticality": {"ro": "Criticitate", "en": "Criticality"},
    "col.exposure": {"ro": "Expunere", "en": "Exposure"},
    "col.verification": {"ro": "Verificare", "en": "Verification"},
    "col.check": {"ro": "Verificare", "en": "Check"},
    "col.profile": {"ro": "Profil", "en": "Profile"},
    "col.tool": {"ro": "Instrument", "en": "Tool"},
    "col.tool_version": {"ro": "Versiune instrument", "en": "Tool version"},
    "col.executor": {"ro": "Executor", "en": "Executor"},
    "col.finding": {"ro": "Constatare", "en": "Finding"},
    "col.severity": {"ro": "Severitate (scanner)", "en": "Severity (scanner)"},
    "col.confidence": {"ro": "Încredere", "en": "Confidence"},
    "col.status": {"ro": "Stare sursă", "en": "Source status"},
    "col.target": {"ro": "Țintă", "en": "Target"},
    "col.reviewed_by": {"ro": "Revizuit de", "en": "Reviewed by"},
    "col.cve": {"ro": "CVE", "en": "CVE"},
    "col.product": {"ro": "Produs / versiune", "en": "Product / version"},
    "col.match": {"ro": "Clasă potrivire", "en": "Match class"},
    "col.cvss": {"ro": "CVSS (NVD)", "en": "CVSS (NVD)"},
    "col.epss": {"ro": "EPSS (FIRST)", "en": "EPSS (FIRST)"},
    "col.risk": {"ro": "Risc intern", "en": "Internal risk"},
    "col.kev": {"ro": "KEV", "en": "KEV"},
    "col.decision": {"ro": "Decizia auditorului", "en": "Auditor decision"},
    "col.justification": {"ro": "Justificare", "en": "Justification"},
    "col.priority": {"ro": "Prioritate", "en": "Priority"},
    "col.recommendation": {"ro": "Recomandare", "en": "Recommendation"},
    "col.due": {"ro": "Termen", "en": "Due"},
    "col.retest": {"ro": "Retestare", "en": "Retest"},
    "col.exception": {"ro": "Excepție", "en": "Exception"},
    "col.valid": {"ro": "Valabilitate", "en": "Validity"},
    "col.id": {"ro": "Identificator", "en": "Identifier"},
    "col.collected": {"ro": "Colectat la", "en": "Collected at"},
    "col.source": {"ro": "Sursă", "en": "Source"},
    "col.sha256": {"ro": "SHA-256", "en": "SHA-256"},
    "col.outcome": {"ro": "Rezultat", "en": "Outcome"},
    "col.collector": {"ro": "Proces de colectare", "en": "Collection process"},
    "col.linked": {"ro": "Constatări asociate", "en": "Linked findings"},
    "col.control": {"ro": "Control", "en": "Control"},
    "col.title": {"ro": "Titlu", "en": "Title"},
    "col.assessor": {"ro": "Auditor", "en": "Auditor"},
    "col.date": {"ro": "Data", "en": "Date"},
    "col.evidence": {"ro": "Dovezi", "en": "Evidence"},
    "col.framework": {"ro": "Cadru", "en": "Framework"},
    "col.version": {"ro": "Versiune", "en": "Version"},
    "col.completeness": {"ro": "Completitudine catalog", "en": "Catalogue completeness"},
    "col.file": {"ro": "Fișier", "en": "File"},
    "col.antivirus": {"ro": "Antivirus", "en": "Antivirus"},
    "col.level": {"ro": "Nivel", "en": "Level"},
    "col.count": {"ro": "Număr", "en": "Count"},
    "col.history": {"ro": "Istoric decizii", "en": "Decision history"},
    "col.author": {"ro": "Încărcat de", "en": "Uploaded by"},
    "decision.CONFIRM": {"ro": "confirmat", "en": "confirmed"},
    "decision.REJECT": {"ro": "respins", "en": "rejected"},
    "decision.INSUFFICIENT_EVIDENCE": {"ro": "dovezi insuficiente", "en": "insufficient evidence"},
    "decision.none": {"ro": "fără decizie", "en": "no decision"},
    "risk.none": {"ro": "neevaluat", "en": "not assessed"},
    "epss.stale": {"ro": "expirat", "en": "stale"},
}


def t(lang: str, key: str, **params: Any) -> str:
    entry = TEXT[key]
    text = entry.get(lang) or entry["en"]
    return text.format(**params) if params else text
