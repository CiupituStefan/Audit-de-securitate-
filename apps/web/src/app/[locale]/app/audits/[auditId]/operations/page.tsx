import { LibraryAccessProvider } from "@/components/library/library-picker";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load, loadAudit } from "@/lib/audit-data";
import { buildQuery } from "@/lib/audits";
import { getSession } from "@/lib/server-api";
import { TASK_STATUSES, REQUEST_STATUSES, parseTab, type AuditTask, type CalendarEvent, type Conversation, type DocumentRequest } from "@/lib/operations";
import type { Page, TeamMember, UserRef } from "@/lib/types";
import { AuditHeader } from "@/components/audits/audit-header";
import { Pagination } from "@/components/audits/pagination";
import { CalendarPanel } from "@/components/operations/calendar-panel";
import { ConversationsPanel } from "@/components/operations/conversations-panel";
import { OpsTabs } from "@/components/operations/ops-tabs";
import { RequestsPanel } from "@/components/operations/requests-panel";
import { TaskBoard } from "@/components/operations/task-board";
import { AuditQuestionnaires } from "@/components/questionnaires/audit-questionnaires";
import type { PublishedVersion, QuestionnaireDetail, QuestionnaireSummary } from "@/lib/questionnaire";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";

type Props = PageProps<"/[locale]/app/audits/[auditId]/operations">;
const PAGE_SIZE = 20;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Operations" });
  return { title: t("title"), robots: { index: false } };
}

/** Audit calendar window shown on the tab: 30 days back, 60 days ahead. */
function calendarWindow(): { from: string; to: string } {
  const now = Date.now();
  return { from: new Date(now - 30 * 86_400_000).toISOString(), to: new Date(now + 60 * 86_400_000).toISOString() };
}

const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

export default async function AuditOperationsPage({ params, searchParams }: Props) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Operations");
  const ta = await getTranslations("Audits");
  const tc = await getTranslations("Common");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const tab = parseTab(sp.tab);
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const p = audit.permissions;
  const clientView = audit.viewer_side === "client";
  const platformView = audit.viewer_side === "platform";
  const session = await getSession(locale);
  const meId = session?.user.id ?? "";
  const today = new Date().toISOString().slice(0, 10);
  const page = Math.max(1, Number(one(sp.page)) || 1);
  const status = one(sp.status);
  const q = one(sp.q)?.slice(0, 100);
  const overdue = one(sp.overdue) === "1";

  // Assignable people: the audit's provider team members whose rights are in force.
  let people: UserRef[] = [];
  if (!clientView && (p.manage_tasks || p.manage_calendar)) {
    const team = await load<TeamMember[]>(`/audits/${audit.id}/team`, locale);
    if (team.ok) people = team.data.filter((m) => m.effective !== false).map((m) => m.user);
  }
  // Client contacts, for request assignees and engagement meetings (provider side only).
  let clientPeople: UserRef[] = [];
  if (
    !clientView &&
    ((tab === "requests" && p.manage_requests) || (tab === "calendar" && p.manage_calendar) || (tab === "questionnaires" && p.manage_questionnaires))
  ) {
    const contacts = await load<UserRef[]>(`/audits/${audit.id}/client-contacts`, locale);
    if (contacts.ok) clientPeople = contacts.data;
  }

  let body: React.ReactNode;
  const base = `/app/audits/${audit.id}/operations`;
  if (tab === "tasks" || tab === "requests") {
    const statuses = tab === "tasks" ? TASK_STATUSES : REQUEST_STATUSES;
    const qs = buildQuery({
      status: status && (statuses as readonly string[]).includes(status) ? status : undefined,
      q: q || undefined,
      overdue: tab === "tasks" && overdue ? "true" : undefined,
      page: page > 1 ? page : undefined,
      page_size: PAGE_SIZE,
    });
    const filterParams = { tab, status, q, overdue: overdue ? "1" : undefined };
    const filters = (
      <form method="get" className="flex flex-col gap-2 sm:flex-row sm:items-end" role="search">
        <input type="hidden" name="tab" value={tab} />
        <label className="flex flex-col gap-1 text-sm sm:w-56">
          {t(`${tab}.filterStatus` as Parameters<typeof t>[0])}
          <Select name="status" defaultValue={status ?? ""}>
            <option value="">{tc("all")}</option>
            {statuses.map((s) => (
              <option key={s} value={s}>
                {t(`${tab}.statuses.${s}` as Parameters<typeof t>[0])}
              </option>
            ))}
          </Select>
        </label>
        <label className="flex flex-1 flex-col gap-1 text-sm">
          {t(`${tab}.search` as Parameters<typeof t>[0])}
          <Input name="q" defaultValue={q ?? ""} maxLength={100} type="search" />
        </label>
        {tab === "tasks" ? (
          <label className="flex items-center gap-2 text-sm sm:pb-2">
            <input type="checkbox" name="overdue" value="1" defaultChecked={overdue} />
            {t("tasks.filterOverdue")}
          </label>
        ) : null}
        <Button type="submit" variant="outline">
          {t(`${tab}.apply` as Parameters<typeof t>[0])}
        </Button>
      </form>
    );
    if (tab === "tasks") {
      const res = await load<Page<AuditTask>>(`/audits/${audit.id}/tasks${qs}`, locale);
      body = !res.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : (
        <>
          {filters}
          <TaskBoard
            auditId={audit.id}
            tasks={res.data.items}
            people={people}
            canManage={!!p.manage_tasks && !closed}
            canWork={!!p.work_tasks && !closed}
            meId={meId}
            clientView={clientView}
            today={today}
          />
          <Pagination basePath={base} params={filterParams} page={res.data.page} pageSize={res.data.page_size} total={res.data.total} />
        </>
      );
    } else {
      const res = await load<Page<DocumentRequest>>(`/audits/${audit.id}/requests${qs}`, locale);
      body = !res.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : (
        <>
          {filters}
          <RequestsPanel
            auditId={audit.id}
            requests={res.data.items}
            clientPeople={clientPeople}
            canManage={!!p.manage_requests && !closed}
            canRespond={!!p.respond_requests && !closed}
            canUseLibrary={!!p.manage_documents && !closed}
            today={today}
          />
          <Pagination basePath={base} params={filterParams} page={res.data.page} pageSize={res.data.page_size} total={res.data.total} />
        </>
      );
    }
  } else if (tab === "questionnaires") {
    const qid = one(sp.qid);
    const validQid = qid && /^[0-9a-f-]{36}$/i.test(qid) ? qid : null;
    const canManage = !!p.manage_questionnaires && !closed;
    const [list, detail, versions] = await Promise.all([
      load<QuestionnaireSummary[]>(`/audits/${audit.id}/questionnaires`, locale),
      validQid ? load<QuestionnaireDetail>(`/audits/${audit.id}/questionnaires/${validQid}`, locale) : Promise.resolve(null),
      canManage ? load<PublishedVersion[]>(`/audits/${audit.id}/questionnaire-versions`, locale) : Promise.resolve(null),
    ]);
    body = !list.ok ? (
      <Alert variant="error">{t("loadError")}</Alert>
    ) : (
      <>
        {detail && !detail.ok ? <Alert variant="error">{t("loadError")}</Alert> : null}
        <LibraryAccessProvider enabled={!!p.manage_documents && !closed}>
          <AuditQuestionnaires
            auditId={audit.id}
            items={list.data}
            selected={detail && detail.ok ? detail.data : null}
            versions={versions && versions.ok ? versions.data : []}
            clientPeople={clientPeople}
            canManage={canManage}
            canAnswer={!!p.answer_questionnaires && !closed}
            clientView={clientView}
            today={today}
          />
        </LibraryAccessProvider>
      </>
    );
  } else if (tab === "calendar") {
    const { from, to } = calendarWindow();
    const res = await load<CalendarEvent[]>(`/audits/${audit.id}/calendar${buildQuery({ from, to, include_cancelled: "true" })}`, locale);
    body = !res.ok ? (
      <Alert variant="error">{t("loadError")}</Alert>
    ) : (
      <CalendarPanel auditId={audit.id} events={res.data} people={people} clientPeople={clientPeople} canManage={!!p.manage_calendar && !closed} />
    );
  } else {
    const res = await load<Conversation[]>(`/audits/${audit.id}/conversations`, locale);
    body = !res.ok ? (
      <Alert variant="error">{t("loadError")}</Alert>
    ) : (
      <ConversationsPanel auditId={audit.id} conversations={res.data} canPost={!!p.post_messages && !closed} clientView={clientView} platformView={platformView} />
    );
  }

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{t("title")}</h2>
        <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
      </div>
      <OpsTabs auditId={audit.id} active={tab} />
      {closed ? <Alert variant="info">{t("closedAudit")}</Alert> : null}
      {body}
    </div>
  );
}
