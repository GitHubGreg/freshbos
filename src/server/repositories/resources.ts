import { and, asc, desc, eq, sql } from "drizzle-orm";
import type { DatabaseClient } from "../../db/client";
import {
  accounts,
  bankConnections,
  bankTransactions,
  billLines,
  billPayments,
  bills,
  billVendors,
  businesses,
  businessResources,
  businessSettings,
  checkoutLinks,
  clientContacts,
  clients,
  creditNoteLines,
  creditNotes,
  estimateLines,
  estimates,
  expenseAttachments,
  expenseCategories,
  expenses,
  expenseTaxes,
  files,
  invoiceLines,
  invoicePaymentOptions,
  invoices,
  items,
  journalEntryAccounts,
  journalEntryDetails,
  journalEntrySubAccounts,
  manualJournalEntries,
  memberships,
  onlinePaymentOrders,
  otherIncomes,
  payments,
  projects,
  projectServices,
  recurringProfiles,
  retainers,
  sentEmails,
  serviceRates,
  services,
  sourceRecords,
  tasks,
  taxes,
  timeEntries,
  users,
} from "../../db/schema";
import { sendEmail } from "../services/email-service";
import { readSettings } from "../settings-store";
import { businessToday, loadReportBusinessInfo } from "./business-info";
import { expenseCost, invoiceIncome, loadExpenseTaxMinor, paymentIncome } from "./income";
import { addMoney, fromMinor, toMinor } from "../../shared/business";
import { validateResourceBody } from "./validation";

/** Sum money values in integer minor units (no spread, safe for large arrays). */
const sumMoney = (values: number[]): number => fromMinor(values.reduce((acc, v) => acc + toMinor(v), 0));
import { ensureDefaultChartOfAccounts } from "./chart-of-accounts";
import { normalizeAccountType } from "./ledger";

export type ResourceName =
  | "clients"
  | "clientContacts"
  | "sentEmails"
  | "invoices"
  | "invoiceLines"
  | "paymentOptions"
  | "invoicePaymentOptions"
  | "estimates"
  | "estimateLines"
  | "payments"
  | "onlinePaymentOrders"
  | "checkoutLinks"
  | "otherIncomes"
  | "otherIncome"
  | "expenses"
  | "expenseCategories"
  | "expenseTaxes"
  | "expenseAttachments"
  | "files"
  | "items"
  | "taxes"
  | "projects"
  | "projectServices"
  | "services"
  | "serviceRates"
  | "tasks"
  | "timeEntries"
  | "webhookCallbacks"
  | "bills"
  | "billLines"
  | "billPayments"
  | "billVendors"
  | "creditNotes"
  | "creditNoteLines"
  | "journalEntryAccounts"
  | "journalEntrySubAccounts"
  | "journalEntryDetails"
  | "manualJournalEntries"
  | "recurringProfiles"
  | "invoiceProfiles"
  | "retainers"
  | "bankConnections"
  | "bankTransactions"
  | "users"
  | "memberships"
  | "businessMemberships"
  | "businesses"
  | "businessSettings"
  | "accounts";

export type ListResourcesOptions = {
  includeArchived?: boolean;
  includeDeleted?: boolean;
  visibilityState?: number | string | null;
  status?: string | null;
  clientSourceId?: string | null;
  projectSourceId?: string | null;
  invoiceSourceId?: string | null;
  currencyCode?: string | null;
  /** Only rows whose primary date (date / createDate / startedAt / issueDate) is on or after this YYYY-MM-DD. */
  from?: string | null;
  /** Only rows whose primary date is on or before this YYYY-MM-DD. */
  to?: string | null;
  /** Page size. When omitted every matching row is returned (backwards compatible). */
  limit?: number | null;
  /** Rows to skip before the page starts. */
  offset?: number | null;
};

type Body = Record<string, unknown>;

/** The signed-in user performing a write, for audit trails. */
export type ResourceActor = { userSourceId: string; name: string };
export type ResourceWriteOptions = { actor?: ResourceActor | null };

/** Error carrying an HTTP status for the route error handler (e.g. 409 for a refused delete). */
function httpError(status: number, message: string): Error {
  return Object.assign(new Error(message), { status });
}

/** Actor and ISO timestamp fields stamped onto every audit-log entry. */
function auditStamp(actor: ResourceActor | null | undefined, nowIso: string) {
  return { actorUserId: actor?.userSourceId ?? null, actorName: actor?.name ?? null, createdAt: nowIso };
}

const ALL_RESOURCE_NAMES = new Set<string>([
  "clients",
  "clientContacts",
  "sentEmails",
  "invoices",
  "invoiceLines",
  "paymentOptions",
  "invoicePaymentOptions",
  "estimates",
  "estimateLines",
  "payments",
  "onlinePaymentOrders",
  "checkoutLinks",
  "otherIncomes",
  "otherIncome",
  "expenses",
  "expenseCategories",
  "expenseTaxes",
  "expenseAttachments",
  "files",
  "items",
  "taxes",
  "projects",
  "projectServices",
  "services",
  "serviceRates",
  "tasks",
  "timeEntries",
  "webhookCallbacks",
  "bills",
  "billLines",
  "billPayments",
  "billVendors",
  "creditNotes",
  "creditNoteLines",
  "journalEntryAccounts",
  "journalEntrySubAccounts",
  "journalEntryDetails",
  "manualJournalEntries",
  "recurringProfiles",
  "invoiceProfiles",
  "retainers",
  "bankConnections",
  "bankTransactions",
  "users",
  "memberships",
  "businessMemberships",
  "businesses",
  "businessSettings",
  "accounts",
]);

export function isTypedResource(resource: string): resource is ResourceName {
  return ALL_RESOURCE_NAMES.has(resource);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Keys that hold credentials. Matched case-insensitively against the end of the key (after dropping `_`/`-`). */
const CREDENTIAL_KEY_RE = /(pass|password|passwordhash|hash|salt|secret|apikey|token|accesstoken|accessurl|privatekey|credentials?)$/i;

/**
 * Drops credential-like keys (tokens, access URLs, secrets, password hashes) from a JSON value.
 * Defense in depth for rows whose raw JSON came from an import or a bank provider: live bank
 * credentials live in bank_connection_credentials and are never read here.
 */
export function stripCredentialKeys<T>(value: T): T {
  if (Array.isArray(value)) return value.map((v) => stripCredentialKeys(v)) as T;
  if (!isRecord(value)) return value;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    if (CREDENTIAL_KEY_RE.test(k.replace(/[_-]/g, ""))) continue;
    out[k] = stripCredentialKeys(v);
  }
  return out as T;
}

/** Description and default tax (tax1) of a service, kept in its rawJson. */
function serviceExtras(rawJson: unknown): { description: string; tax1: string | null } {
  const raw = isRecord(rawJson) ? rawJson : {};
  return { description: str(raw.description) ?? "", tax1: str(raw.tax1) };
}

function withSafeRaw<T extends { rawJson?: unknown }>(row: T): T {
  return { ...row, rawJson: stripCredentialKeys(row.rawJson ?? {}) };
}

function str(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  const s = String(value).trim();
  return s.length > 0 ? s : null;
}

function num(value: unknown): number {
  if (isRecord(value) && "amount" in value) {
    const inner = Number(value.amount);
    return Number.isFinite(inner) ? inner : 0;
  }
  const n = typeof value === "string" ? Number(value) : (value as number);
  return Number.isFinite(n) ? n : 0;
}

function round2(value: number): number {
  return Math.round((value + Number.EPSILON) * 100) / 100;
}

function fmt2(value: unknown): string {
  return round2(num(value)).toFixed(2);
}

function moneyObj(amount: unknown, code: string) {
  return { amount: fmt2(amount), code };
}

function fbTimestamp(date = new Date()): string {
  return date.toISOString().replace("T", " ").slice(0, 19);
}

function unwrapBody(body: Body): Body {
  const wrapperKeys = [
    "client",
    "invoice",
    "estimate",
    "payment",
    "expense",
    "category",
    "item",
    "tax",
    "project",
    "service",
    "service_rate",
    "task",
    "time_entry",
    "bill",
    "billPayment",
    "bill_payment",
    "bill_vendor",
    "vendor",
    "credit_note",
    "creditNote",
    "otherIncome",
    "other_income",
    "profile",
    "retainer",
    "journal_entry_account",
    "journal_entry_detail",
    "manual_journal_entry",
  ];
  for (const key of wrapperKeys) {
    if (isRecord(body[key])) {
      return { ...body, ...(body[key] as Body) };
    }
  }
  return body;
}

function matchesVisibility(
  visState: number | null | undefined,
  opts?: ListResourcesOptions,
  activeFlag?: boolean | null,
): boolean {
  const effectiveVis =
    visState !== undefined && visState !== null
      ? Number(visState)
      : activeFlag === false
        ? 2
        : 0;

  if (opts?.visibilityState !== undefined && opts?.visibilityState !== null && opts?.visibilityState !== "") {
    const v = String(opts.visibilityState).toLowerCase();
    if (v === "all") return true;
    if (v === "archived" || v === "2") return effectiveVis === 2;
    if (v === "deleted" || v === "1") return effectiveVis === 1;
    if (v === "active" || v === "0") return effectiveVis === 0;
  }

  if (opts?.includeDeleted && opts?.includeArchived) return true;
  if (opts?.includeArchived) return effectiveVis !== 1;
  if (opts?.includeDeleted) return effectiveVis !== 2;
  return effectiveVis !== 1 && effectiveVis !== 2;
}

function matchesQuery(row: Record<string, unknown>, query?: string): boolean {
  if (!query || !query.trim()) return true;
  const q = query.trim().toLowerCase();
  const searchableKeys = [
    "sourceId",
    "organization",
    "firstName",
    "lastName",
    "email",
    "phone",
    "busPhone",
    "mobPhone",
    "invoiceNumber",
    "estimateNumber",
    "creditNumber",
    "billNumber",
    "profileNumber",
    "sourceNumber",
    "description",
    "notes",
    "note",
    "terms",
    "poNumber",
    "vendor",
    "name",
    "accountName",
    "accountNumber",
    "subAccountName",
    "subAccountNumber",
    "title",
    "category",
    "categoryName",
    "sourceName",
    "sku",
    "type",
    "status",
    "displayStatus",
    "v3Status",
    "uiStatus",
    "paymentStatus",
    "amount",
    "currencyCode",
    "institutionName",
    "merchant",
    "originalFilename",
    "toEmail",
    "subject",
  ];
  for (const key of searchableKeys) {
    const val = row[key];
    if (val !== undefined && val !== null && String(val).toLowerCase().includes(q)) {
      return true;
    }
  }
  return false;
}

function applyCommonFilters<T extends Record<string, unknown>>(
  rows: T[],
  query?: string,
  opts?: ListResourcesOptions,
): T[] {
  return rows.filter((row) => {
    const vis = row.visibilityState as number | null | undefined;
    const active = row.active as boolean | null | undefined;
    if (!matchesVisibility(vis, opts, active)) return false;

    if (opts?.clientSourceId && String(row.clientSourceId ?? "") !== String(opts.clientSourceId)) {
      return false;
    }
    if (opts?.projectSourceId && String(row.projectSourceId ?? "") !== String(opts.projectSourceId)) {
      return false;
    }
    if (opts?.invoiceSourceId && String(row.invoiceSourceId ?? "") !== String(opts.invoiceSourceId)) {
      return false;
    }
    if (opts?.currencyCode && String(row.currencyCode ?? "").toUpperCase() !== String(opts.currencyCode).toUpperCase()) {
      return false;
    }
    if (opts?.status && opts.status !== "all") {
      const target = opts.status.toLowerCase();
      const candidates = [
        row.status,
        row.v3Status,
        row.displayStatus,
        row.uiStatus,
        row.paymentStatus,
        row.billedStatus,
      ]
        .filter(Boolean)
        .map((s) => String(s).toLowerCase());
      if (!candidates.includes(target)) return false;
    }
    return matchesQuery(row, query);
  });
}

function formatInvoiceRow(
  inv: typeof invoices.$inferSelect,
  lines: Array<typeof invoiceLines.$inferSelect>,
  invPayments?: Array<typeof payments.$inferSelect>,
  baseCurrency = "",
) {
  const raw = isRecord(inv.rawJson) ? inv.rawJson : {};
  const rawLines = Array.isArray(raw.lines) ? (raw.lines as Array<Record<string, unknown>>) : [];

  const normalizedLines =
    lines.length > 0
      ? lines.map((l, idx) => ({
          ...l,
          lineid: Number(l.sourceId) || l.position || idx + 1,
          qty: l.quantity ?? "1",
          unitCost: l.unitCostAmount ?? "0.00",
          unit_cost: moneyObj(l.unitCostAmount ?? 0, l.currencyCode ?? inv.currencyCode ?? baseCurrency),
        }))
      : rawLines.map((l, idx) => {
          const qty = String(l.qty ?? l.quantity ?? "1");
          const unitCostAmt = fmt2(l.unit_cost ?? l.unitCost ?? 0);
          const lineAmt = fmt2(l.amount ?? num(qty) * num(unitCostAmt));
          const r1 = str(l.taxPercent1 ?? l.taxAmount1 ?? l.taxRate1) ?? "0";
          const r2 = str(l.taxPercent2 ?? l.taxAmount2 ?? l.taxRate2) ?? "0";
          const t1 = fmt2((num(lineAmt) * num(r1)) / 100);
          const t2 = fmt2((num(lineAmt) * num(r2)) / 100);
          return {
            id: idx + 1,
            invoiceSourceId: inv.sourceId,
            sourceId: String(l.lineid ?? idx + 1),
            position: idx + 1,
            lineType: String(l.type ?? "0"),
            name: str(l.name),
            description: str(l.description),
            quantity: qty,
            qty,
            unitCostAmount: unitCostAmt,
            unitCost: unitCostAmt,
            unit_cost: moneyObj(unitCostAmt, inv.currencyCode ?? baseCurrency),
            unitCostCurrencyCode: inv.currencyCode ?? baseCurrency,
            amount: lineAmt,
            currencyCode: inv.currencyCode ?? baseCurrency,
            taxName1: str(l.taxName1),
            taxRate1: r1,
            taxAmount1: t1,
            taxName2: str(l.taxName2),
            taxRate2: r2,
            taxAmount2: t2,
            compoundedTax: Boolean(l.compounded_tax),
            modernTimeEntriesJson: Array.isArray(l.modern_time_entries) ? l.modern_time_entries : [],
            expenseSourceId: l.expenseid && Number(l.expenseid) > 0 ? String(l.expenseid) : null,
            itemSourceId: null,
            taskSourceId: l.taskno ? String(l.taskno) : null,
            updatedAt: inv.updatedAt,
            rawJson: l,
          };
        });

  const taxTotalNum = sumMoney(normalizedLines.flatMap((l) => [num(l.taxAmount1), num(l.taxAmount2)]));
  const amountNum = num(inv.amount);
  const paidNum =
    invPayments !== undefined
      ? invPayments
          .filter((p) => (p.visibilityState ?? 0) !== 1)
          .reduce((s, p) => s + num(p.amount), 0)
      : num(inv.paidAmount ?? amountNum - num(inv.outstanding));
  const outstandingNum = inv.outstanding !== null && inv.outstanding !== undefined
    ? num(inv.outstanding)
    : Math.max(0, round2(amountNum - paidNum));

  const v3Status = inv.v3Status || inv.status || "draft";
  const displayStatus = inv.displayStatus || (v3Status === "draft" ? "draft" : "sent");
  const paymentStatus =
    inv.paymentStatus ||
    (outstandingNum <= 0 && amountNum > 0 ? "paid" : paidNum > 0 ? "partial" : "unpaid");

  const projectRef = raw.projectSourceId ?? raw.project_id ?? raw.projectid;
  return {
    ...inv,
    projectSourceId: projectRef !== undefined && projectRef !== null && projectRef !== "" && projectRef !== 0 ? String(projectRef) : null,
    status: inv.status || v3Status,
    v3Status,
    displayStatus,
    paymentStatus,
    amount: fmt2(amountNum),
    paidAmount: fmt2(paidNum),
    netPaidAmount: fmt2(inv.netPaidAmount ?? paidNum),
    outstanding: fmt2(outstandingNum),
    discountTotal: fmt2(inv.discountTotal ?? 0),
    taxTotal: fmt2(taxTotalNum),
    currencyCode: inv.currencyCode || baseCurrency,
    lines: normalizedLines,
    ...(invPayments !== undefined ? { payments: invPayments } : {}),
  };
}

function formatEstimateRow(
  est: typeof estimates.$inferSelect,
  lines: Array<typeof estimateLines.$inferSelect>,
  baseCurrency = "",
) {
  const raw = isRecord(est.rawJson) ? est.rawJson : {};
  const rawLines = Array.isArray(raw.lines) ? (raw.lines as Array<Record<string, unknown>>) : [];

  const normalizedLines =
    lines.length > 0
      ? lines.map((l, idx) => ({
          ...l,
          lineid: Number(l.sourceId) || l.position || idx + 1,
          qty: l.quantity ?? "1",
          unitCost: l.unitCostAmount ?? "0.00",
          unit_cost: moneyObj(l.unitCostAmount ?? 0, l.currencyCode ?? est.currencyCode ?? baseCurrency),
        }))
      : rawLines.map((l, idx) => {
          const qty = String(l.qty ?? l.quantity ?? "1");
          const unitCostAmt = fmt2(l.unit_cost ?? l.unitCost ?? 0);
          const lineAmt = fmt2(l.amount ?? num(qty) * num(unitCostAmt));
          const r1 = str(l.taxPercent1 ?? l.taxAmount1 ?? l.taxRate1) ?? "0";
          const r2 = str(l.taxPercent2 ?? l.taxAmount2 ?? l.taxRate2) ?? "0";
          const t1 = fmt2((num(lineAmt) * num(r1)) / 100);
          const t2 = fmt2((num(lineAmt) * num(r2)) / 100);
          return {
            id: idx + 1,
            estimateSourceId: est.sourceId,
            sourceId: String(l.lineid ?? idx + 1),
            position: idx + 1,
            lineType: String(l.type ?? "0"),
            name: str(l.name),
            description: str(l.description),
            quantity: qty,
            qty,
            unitCostAmount: unitCostAmt,
            unitCost: unitCostAmt,
            unit_cost: moneyObj(unitCostAmt, est.currencyCode ?? baseCurrency),
            unitCostCurrencyCode: est.currencyCode ?? baseCurrency,
            amount: lineAmt,
            currencyCode: est.currencyCode ?? baseCurrency,
            taxName1: str(l.taxName1),
            taxRate1: r1,
            taxAmount1: t1,
            taxName2: str(l.taxName2),
            taxRate2: r2,
            taxAmount2: t2,
            compoundedTax: Boolean(l.compounded_tax),
            itemSourceId: null,
            taskSourceId: l.taskid ? String(l.taskid) : null,
            rawJson: l,
          };
        });

  const taxTotalNum = sumMoney(normalizedLines.flatMap((l) => [num(l.taxAmount1), num(l.taxAmount2)]));
  const uiStatus = est.uiStatus || est.v3Status || est.status || "draft";

  return {
    ...est,
    status: est.status || uiStatus,
    uiStatus,
    v3Status: est.v3Status || uiStatus,
    displayStatus: est.displayStatus || (uiStatus === "draft" ? "draft" : "sent"),
    amount: fmt2(est.amount ?? 0),
    discountTotal: fmt2(est.discountTotal ?? 0),
    taxTotal: fmt2(taxTotalNum),
    currencyCode: est.currencyCode || baseCurrency,
    lines: normalizedLines,
  };
}

/** Primary calendar date of a listed row, used by the from/to filters. */
function rowDate(row: Record<string, unknown>): string | null {
  for (const key of ["date", "createDate", "startedAt", "startDate", "issueDate", "userEnteredDate"]) {
    const v = row[key];
    if (typeof v === "string" && v.length >= 10) return v.slice(0, 10);
  }
  return null;
}

export function listResources(
  db: DatabaseClient,
  resource: ResourceName,
  query?: string,
  opts?: ListResourcesOptions,
) {
  const rows = listResourcesUnpaged(db, resource, query, opts) as unknown;
  if (!Array.isArray(rows)) return rows as ReturnType<typeof listResourcesUnpaged>;
  let out = rows as Array<Record<string, unknown>>;
  const from = opts?.from?.slice(0, 10);
  const to = opts?.to?.slice(0, 10);
  if (from || to) {
    out = out.filter((r) => {
      const d = rowDate(r);
      if (!d) return false;
      return (!from || d >= from) && (!to || d <= to);
    });
  }
  const offset = Math.max(0, Math.floor(Number(opts?.offset ?? 0)) || 0);
  const limit = opts?.limit != null ? Math.max(0, Math.floor(Number(opts.limit)) || 0) : undefined;
  if (offset || limit !== undefined) out = out.slice(offset, limit !== undefined ? offset + limit : undefined);
  return out as unknown as ReturnType<typeof listResourcesUnpaged>;
}

function listResourcesUnpaged(
  db: DatabaseClient,
  resource: ResourceName,
  query?: string,
  opts?: ListResourcesOptions,
) {
  const baseCurrency = loadReportBusinessInfo(db).baseCurrency;
  switch (resource) {
    case "clients": {
      const rows = db.select().from(clients).orderBy(desc(clients.updatedAt), desc(clients.id)).all();
      const allContacts = db.select().from(clientContacts).all();
      const byClient = new Map<string, Array<typeof clientContacts.$inferSelect>>();
      for (const ct of allContacts) {
        const list = byClient.get(ct.clientSourceId) ?? [];
        list.push(ct);
        byClient.set(ct.clientSourceId, list);
      }
      const enriched = rows.map((r) => ({
        ...r,
        contacts: byClient.get(r.sourceId) ?? [],
      }));
      return applyCommonFilters(enriched, query, opts);
    }

    case "clientContacts": {
      const rows = db.select().from(clientContacts).orderBy(desc(clientContacts.id)).all();
      return applyCommonFilters(rows, query, { ...opts, visibilityState: "all" });
    }

    case "sentEmails": {
      const rows = db.select().from(sentEmails).orderBy(desc(sentEmails.sentAt), desc(sentEmails.id)).all();
      return applyCommonFilters(rows, query, { ...opts, visibilityState: "all" });
    }

    case "invoices": {
      const rows = db.select().from(invoices).orderBy(desc(invoices.createDate), desc(invoices.id)).all();
      const allLines = db
        .select()
        .from(invoiceLines)
        .orderBy(asc(invoiceLines.position), asc(invoiceLines.id))
        .all();
      const linesByInv = new Map<string, Array<typeof invoiceLines.$inferSelect>>();
      for (const line of allLines) {
        const arr = linesByInv.get(line.invoiceSourceId) ?? [];
        arr.push(line);
        linesByInv.set(line.invoiceSourceId, arr);
      }
      const formatted = rows.map((inv) => formatInvoiceRow(inv, linesByInv.get(inv.sourceId) ?? [], undefined, baseCurrency));
      return applyCommonFilters(formatted, query, opts);
    }

    case "invoiceLines": {
      const rows = db
        .select()
        .from(invoiceLines)
        .orderBy(asc(invoiceLines.invoiceSourceId), asc(invoiceLines.position))
        .all();
      return applyCommonFilters(rows, query, { ...opts, visibilityState: "all" });
    }

    case "paymentOptions":
    case "invoicePaymentOptions": {
      const rows = db.select().from(invoicePaymentOptions).orderBy(desc(invoicePaymentOptions.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({ ...r, sourceId: r.invoiceSourceId })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "estimates": {
      const rows = db.select().from(estimates).orderBy(desc(estimates.createDate), desc(estimates.id)).all();
      const allLines = db
        .select()
        .from(estimateLines)
        .orderBy(asc(estimateLines.position), asc(estimateLines.id))
        .all();
      const linesByEst = new Map<string, Array<typeof estimateLines.$inferSelect>>();
      for (const line of allLines) {
        const arr = linesByEst.get(line.estimateSourceId) ?? [];
        arr.push(line);
        linesByEst.set(line.estimateSourceId, arr);
      }
      const formatted = rows.map((est) => formatEstimateRow(est, linesByEst.get(est.sourceId) ?? [], baseCurrency));
      return applyCommonFilters(formatted, query, opts);
    }

    case "estimateLines": {
      const rows = db
        .select()
        .from(estimateLines)
        .orderBy(asc(estimateLines.estimateSourceId), asc(estimateLines.position))
        .all();
      return applyCommonFilters(rows, query, { ...opts, visibilityState: "all" });
    }

    case "payments": {
      const rows = db.select().from(payments).orderBy(desc(payments.date), desc(payments.id)).all();
      return applyCommonFilters(rows, query, opts);
    }

    case "onlinePaymentOrders": {
      const rows = db
        .select()
        .from(onlinePaymentOrders)
        .orderBy(desc(onlinePaymentOrders.transactionDate), desc(onlinePaymentOrders.id))
        .all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.chargeId ?? r.gateway ?? r.sourceId,
          issueDate: r.transactionDate,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "checkoutLinks": {
      const rows = db.select().from(checkoutLinks).orderBy(desc(checkoutLinks.createdAt), desc(checkoutLinks.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.name,
          status: r.active ? "active" : "inactive",
        })),
        query,
        opts,
      );
    }

    case "otherIncome":
    case "otherIncomes": {
      const rows = db.select().from(otherIncomes).orderBy(desc(otherIncomes.date), desc(otherIncomes.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.sourceName || r.categoryName || r.note || "Other Income",
          issueDate: r.date,
          type: r.paymentType,
        })),
        query,
        opts,
      );
    }

    case "expenses": {
      const rows = db.select().from(expenses).orderBy(desc(expenses.date), desc(expenses.id)).all();
      const cats = db.select().from(expenseCategories).all();
      const catById = new Map(cats.map((c) => [c.sourceId, c]));
      const enriched = rows.map((e) => {
        const cat = e.categorySourceId ? catById.get(e.categorySourceId) : undefined;
        return {
          ...e,
          categoryName: cat?.category ?? null,
          category_name: cat?.category ?? null,
          category: cat ?? null,
        };
      });
      return applyCommonFilters(enriched, query, opts);
    }

    case "expenseCategories": {
      const rows = db.select().from(expenseCategories).orderBy(asc(expenseCategories.category)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.category,
          name: r.category,
        })),
        query,
        opts,
      );
    }

    case "expenseTaxes": {
      const rows = db.select().from(expenseTaxes).orderBy(desc(expenseTaxes.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({ ...r, sourceId: `${r.expenseSourceId}:${r.slot}` })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "expenseAttachments": {
      const rows = db.select().from(expenseAttachments).orderBy(desc(expenseAttachments.id)).all();
      return applyCommonFilters(rows, query, { ...opts, visibilityState: "all" });
    }

    case "files": {
      const rows = db.select().from(files).orderBy(desc(files.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.originalFilename ?? r.sourceFilename ?? r.sourceId,
          status: r.storageStatus,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "items": {
      const rows = db.select().from(items).orderBy(desc(items.updatedAt), desc(items.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.name || r.description || r.sourceId,
          amount: r.unitCostAmount,
          currencyCode: r.unitCostCurrencyCode || baseCurrency,
          qty: r.quantity ?? "1",
        })),
        query,
        opts,
      );
    }

    case "taxes": {
      const rows = db.select().from(taxes).orderBy(asc(taxes.name), asc(taxes.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.name,
          sourceNumber: r.number,
          rate: r.amount,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "projects": {
      const rows = db.select().from(projects).orderBy(desc(projects.updatedAt), desc(projects.id)).all();
      const projSvcs = db.select().from(projectServices).all();
      const svcsByProj = new Map<string, Array<typeof projectServices.$inferSelect>>();
      for (const ps of projSvcs) {
        const list = svcsByProj.get(ps.projectSourceId) ?? [];
        list.push(ps);
        svcsByProj.set(ps.projectSourceId, list);
      }
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          amount: r.fixedPriceAmount ?? r.flatRate ?? r.rateAmount ?? r.billedAmount ?? "0.00",
          currencyCode: baseCurrency,
          status: r.complete ? "complete" : r.active === false ? "archived" : r.billedStatus || "active",
          type: r.projectType,
          visibilityState: r.active === false ? 2 : 0,
          services: svcsByProj.get(r.sourceId) ?? [],
        })),
        query,
        opts,
      );
    }

    case "projectServices": {
      const rows = db.select().from(projectServices).orderBy(asc(projectServices.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({ ...r, sourceId: `${r.projectSourceId}:${r.serviceSourceId}` })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "services": {
      const rows = db.select().from(services).orderBy(asc(services.name), asc(services.id)).all();
      const rates = db.select().from(serviceRates).all();
      const rateBySvc = new Map(rates.map((rt) => [rt.serviceSourceId, rt]));
      return applyCommonFilters(
        rows.map((r) => {
          const rt = rateBySvc.get(r.sourceId);
          return {
            ...r,
            ...serviceExtras(r.rawJson),
            title: r.name,
            rate: rt?.amount ?? "0.00",
            amount: rt?.amount ?? "0.00",
            currencyCode: rt?.currencyCode ?? baseCurrency,
          };
        }),
        query,
        opts,
      );
    }

    case "serviceRates": {
      const rows = db.select().from(serviceRates).orderBy(asc(serviceRates.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          sourceId: r.serviceSourceId,
          rate: r.amount,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "tasks": {
      const rows = db.select().from(tasks).orderBy(asc(tasks.name), asc(tasks.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.name,
          rate: r.rateAmount,
          amount: r.rateAmount,
          currencyCode: baseCurrency,
        })),
        query,
        opts,
      );
    }

    case "timeEntries": {
      const rows = db.select().from(timeEntries).orderBy(desc(timeEntries.startedAt), desc(timeEntries.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.note || "Time Entry",
          issueDate: r.startedAt ? r.startedAt.slice(0, 10) : null,
          startDate: r.startedAt,
          status: r.billed ? "billed" : !r.isLogged && r.activeTimer ? "running" : "unbilled",
          visibilityState: 0,
        })),
        query,
        opts,
      );
    }

    case "bills": {
      const rows = db.select().from(bills).orderBy(desc(bills.issueDate), desc(bills.id)).all();
      const lines = db.select().from(billLines).all();
      const linesByBill = new Map<string, Array<typeof billLines.$inferSelect>>();
      for (const l of lines) {
        const list = linesByBill.get(l.billSourceId) ?? [];
        list.push(l);
        linesByBill.set(l.billSourceId, list);
      }
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.billNumber || r.notes || `Bill ${r.sourceId}`,
          sourceNumber: r.billNumber,
          balance: r.outstandingAmount,
          lines: linesByBill.get(r.sourceId) ?? [],
        })),
        query,
        opts,
      );
    }

    case "billLines": {
      const rows = db.select().from(billLines).orderBy(asc(billLines.id)).all();
      return applyCommonFilters(rows, query, { ...opts, visibilityState: "all" });
    }

    case "billPayments": {
      const rows = db.select().from(billPayments).orderBy(desc(billPayments.date), desc(billPayments.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.note || r.type || "Bill Payment",
          issueDate: r.date,
        })),
        query,
        opts,
      );
    }

    case "billVendors": {
      const rows = db.select().from(billVendors).orderBy(asc(billVendors.name), desc(billVendors.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.name,
          organization: r.name,
        })),
        query,
        opts,
      );
    }

    case "creditNotes": {
      const rows = db.select().from(creditNotes).orderBy(desc(creditNotes.date), desc(creditNotes.id)).all();
      const lines = db.select().from(creditNoteLines).all();
      const linesByCredit = new Map<string, Array<typeof creditNoteLines.$inferSelect>>();
      for (const l of lines) {
        const list = linesByCredit.get(l.creditNoteSourceId) ?? [];
        list.push(l);
        linesByCredit.set(l.creditNoteSourceId, list);
      }
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.description || r.creditNumber || r.sourceId,
          sourceNumber: r.creditNumber,
          issueDate: r.date,
          balance: r.remainingAmount,
          lines: linesByCredit.get(r.sourceId) ?? [],
        })),
        query,
        opts,
      );
    }

    case "creditNoteLines": {
      const rows = db.select().from(creditNoteLines).orderBy(asc(creditNoteLines.id)).all();
      return applyCommonFilters(rows, query, { ...opts, visibilityState: "all" });
    }

    case "journalEntryAccounts": {
      ensureDefaultChartOfAccounts(db, loadReportBusinessInfo(db).baseCurrency);
      const rows = db
        .select()
        .from(journalEntryAccounts)
        .orderBy(asc(journalEntryAccounts.accountNumber), asc(journalEntryAccounts.id))
        .all();
      const subs = db
        .select()
        .from(journalEntrySubAccounts)
        .orderBy(asc(journalEntrySubAccounts.subAccountNumber), asc(journalEntrySubAccounts.id))
        .all();
      const subsByParent = new Map<string, Array<typeof journalEntrySubAccounts.$inferSelect>>();
      for (const sub of subs) {
        if (!sub.parentAccountSourceId) continue;
        const list = subsByParent.get(sub.parentAccountSourceId) ?? [];
        list.push(sub);
        subsByParent.set(sub.parentAccountSourceId, list);
      }
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.accountName || r.name,
          sourceNumber: r.accountNumber,
          type: r.accountType,
          amount: r.balance,
          subAccounts: subsByParent.get(r.sourceId) ?? [],
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "journalEntrySubAccounts": {
      const rows = db
        .select()
        .from(journalEntrySubAccounts)
        .orderBy(asc(journalEntrySubAccounts.subAccountNumber), asc(journalEntrySubAccounts.id))
        .all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.name,
          sourceNumber: r.subAccountNumber,
          type: r.accountType,
          amount: r.balance,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "journalEntryDetails": {
      const rows = db
        .select()
        .from(journalEntryDetails)
        .orderBy(desc(journalEntryDetails.userEnteredDate), desc(journalEntryDetails.id))
        .all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.name || r.description || r.accountName,
          sourceNumber: r.accountNumber,
          issueDate: r.userEnteredDate,
          type: r.detailType,
          amount: r.debitAmount ?? r.creditAmount ?? r.balance,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "manualJournalEntries": {
      const rows = db
        .select()
        .from(manualJournalEntries)
        .orderBy(desc(manualJournalEntries.userEnteredDate), desc(manualJournalEntries.id))
        .all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.name || r.description || r.sourceId,
          issueDate: r.userEnteredDate,
          amount: r.totalDebit,
        })),
        query,
        opts,
      );
    }

    case "invoiceProfiles":
    case "recurringProfiles": {
      const rows = db
        .select()
        .from(recurringProfiles)
        .orderBy(desc(recurringProfiles.createDate), desc(recurringProfiles.id))
        .all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.description || r.profileNumber || r.sourceId,
          sourceNumber: r.profileNumber,
          issueDate: r.createDate,
          dueDate: r.nextDate,
        })),
        query,
        opts,
      );
    }

    case "retainers": {
      const rows = db.select().from(retainers).orderBy(desc(retainers.startDate), desc(retainers.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          issueDate: r.startDate,
          dueDate: r.nextIssueDate,
        })),
        query,
        opts,
      );
    }

    case "bankConnections": {
      const rows = db.select().from(bankConnections).orderBy(asc(bankConnections.id)).all();
      return applyCommonFilters(
        rows.map(withSafeRaw).map((r) => ({
          ...r,
          title: r.accountName || r.institutionName,
          amount: r.balance,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "bankTransactions": {
      const rows = db.select().from(bankTransactions).orderBy(desc(bankTransactions.date), desc(bankTransactions.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          title: r.merchant || r.description,
          issueDate: r.date,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "users": {
      const rows = db.select().from(users).orderBy(asc(users.id)).all();
      return applyCommonFilters(
        rows.map(withSafeRaw).map((r) => ({
          ...r,
          title: [r.firstName, r.lastName].filter(Boolean).join(" ") || r.email || r.sourceId,
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "businessMemberships":
    case "memberships": {
      const rows = db.select().from(memberships).orderBy(asc(memberships.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({
          ...r,
          sourceId: String(r.id),
          title: r.role || "owner",
        })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "businesses": {
      const rows = db.select().from(businesses).orderBy(asc(businesses.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({ ...r, title: r.name })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "businessSettings": {
      const rows = db.select().from(businessSettings).orderBy(asc(businessSettings.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({ ...r, sourceId: r.businessSourceId ?? String(r.id), title: r.companyName })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    case "accounts": {
      const rows = db.select().from(accounts).orderBy(asc(accounts.id)).all();
      return applyCommonFilters(
        rows.map((r) => ({ ...r, title: r.name })),
        query,
        { ...opts, visibilityState: "all" },
      );
    }

    default: {
      const rows = db
        .select()
        .from(businessResources)
        .where(eq(businessResources.endpointId, resource))
        .orderBy(desc(businessResources.updatedAt))
        .all();
      return applyCommonFilters(rows, query, opts);
    }
  }
}

export function getResource(db: DatabaseClient, resource: ResourceName, sourceId: string) {
  const baseCurrency = loadReportBusinessInfo(db).baseCurrency;
  switch (resource) {
    case "clients": {
      const client = db.select().from(clients).where(eq(clients.sourceId, sourceId)).get();
      if (!client) return undefined;
      const contacts = db
        .select()
        .from(clientContacts)
        .where(eq(clientContacts.clientSourceId, sourceId))
        .all();
      return { ...client, contacts };
    }
    case "clientContacts":
      return db.select().from(clientContacts).where(eq(clientContacts.sourceId, sourceId)).get();
    case "sentEmails":
      return db.select().from(sentEmails).where(eq(sentEmails.sourceId, sourceId)).get();
    case "invoices": {
      const inv = db.select().from(invoices).where(eq(invoices.sourceId, sourceId)).get();
      if (!inv) return undefined;
      const lines = db
        .select()
        .from(invoiceLines)
        .where(eq(invoiceLines.invoiceSourceId, sourceId))
        .orderBy(asc(invoiceLines.position), asc(invoiceLines.id))
        .all();
      const invPayments = db
        .select()
        .from(payments)
        .where(and(eq(payments.invoiceSourceId, sourceId), sql`${payments.visibilityState} IS NOT 1`))
        .orderBy(desc(payments.date), desc(payments.id))
        .all();
      return formatInvoiceRow(inv, lines, invPayments, baseCurrency);
    }
    case "invoiceLines":
      return db.select().from(invoiceLines).where(eq(invoiceLines.sourceId, sourceId)).get();
    case "paymentOptions":
    case "invoicePaymentOptions": {
      const cleanId = sourceId.replace(/^invoices:/, "");
      return db
        .select()
        .from(invoicePaymentOptions)
        .where(eq(invoicePaymentOptions.invoiceSourceId, cleanId))
        .get();
    }
    case "estimates": {
      const est = db.select().from(estimates).where(eq(estimates.sourceId, sourceId)).get();
      if (!est) return undefined;
      const lines = db
        .select()
        .from(estimateLines)
        .where(eq(estimateLines.estimateSourceId, sourceId))
        .orderBy(asc(estimateLines.position), asc(estimateLines.id))
        .all();
      return formatEstimateRow(est, lines, baseCurrency);
    }
    case "estimateLines":
      return db.select().from(estimateLines).where(eq(estimateLines.sourceId, sourceId)).get();
    case "payments":
      return db.select().from(payments).where(eq(payments.sourceId, sourceId)).get();
    case "onlinePaymentOrders":
      return db.select().from(onlinePaymentOrders).where(eq(onlinePaymentOrders.sourceId, sourceId)).get();
    case "checkoutLinks":
      return db.select().from(checkoutLinks).where(eq(checkoutLinks.sourceId, sourceId)).get();
    case "otherIncome":
    case "otherIncomes":
      return db.select().from(otherIncomes).where(eq(otherIncomes.sourceId, sourceId)).get();
    case "expenses": {
      const exp = db.select().from(expenses).where(eq(expenses.sourceId, sourceId)).get();
      if (!exp) return undefined;
      const category = exp.categorySourceId
        ? db.select().from(expenseCategories).where(eq(expenseCategories.sourceId, exp.categorySourceId)).get()
        : undefined;
      const taxesRows = db
        .select()
        .from(expenseTaxes)
        .where(eq(expenseTaxes.expenseSourceId, sourceId))
        .orderBy(asc(expenseTaxes.slot))
        .all();
      const attachments = db
        .select()
        .from(expenseAttachments)
        .where(eq(expenseAttachments.expenseSourceId, sourceId))
        .all();
      return {
        ...exp,
        categoryName: category?.category ?? null,
        category_name: category?.category ?? null,
        category: category ?? null,
        taxes: taxesRows,
        attachments,
      };
    }
    case "expenseCategories":
      return db.select().from(expenseCategories).where(eq(expenseCategories.sourceId, sourceId)).get();
    case "expenseAttachments":
      return db.select().from(expenseAttachments).where(eq(expenseAttachments.sourceId, sourceId)).get();
    case "files":
      return db.select().from(files).where(eq(files.sourceId, sourceId)).get();
    case "items": {
      const item = db.select().from(items).where(eq(items.sourceId, sourceId)).get();
      if (!item) return undefined;
      return {
        ...item,
        title: item.name || item.description || item.sourceId,
        amount: item.unitCostAmount,
        currencyCode: item.unitCostCurrencyCode || baseCurrency,
      };
    }
    case "taxes":
      return db.select().from(taxes).where(eq(taxes.sourceId, sourceId)).get();
    case "projects": {
      const proj = db.select().from(projects).where(eq(projects.sourceId, sourceId)).get();
      if (!proj) return undefined;
      const projServices = db
        .select()
        .from(projectServices)
        .where(eq(projectServices.projectSourceId, sourceId))
        .all();
      return {
        ...proj,
        amount: proj.fixedPriceAmount ?? proj.flatRate ?? proj.rateAmount ?? proj.billedAmount ?? "0.00",
        status: proj.complete ? "complete" : proj.active === false ? "archived" : proj.billedStatus || "active",
        visibilityState: proj.active === false ? 2 : 0,
        services: projServices,
      };
    }
    case "services": {
      const svc = db.select().from(services).where(eq(services.sourceId, sourceId)).get();
      if (!svc) return undefined;
      const rateRow = db
        .select()
        .from(serviceRates)
        .where(eq(serviceRates.serviceSourceId, sourceId))
        .get();
      return {
        ...svc,
        ...serviceExtras(svc.rawJson),
        title: svc.name,
        rate: rateRow?.amount ?? "0.00",
        amount: rateRow?.amount ?? "0.00",
        currencyCode: rateRow?.currencyCode ?? baseCurrency,
      };
    }
    case "serviceRates": {
      const cleanId = sourceId.replace(/^services:/, "");
      return db.select().from(serviceRates).where(eq(serviceRates.serviceSourceId, cleanId)).get();
    }
    case "tasks": {
      const task = db.select().from(tasks).where(eq(tasks.sourceId, sourceId)).get();
      if (!task) return undefined;
      return {
        ...task,
        title: task.name,
        rate: task.rateAmount,
        amount: task.rateAmount,
        currencyCode: baseCurrency,
      };
    }
    case "timeEntries":
      return db.select().from(timeEntries).where(eq(timeEntries.sourceId, sourceId)).get();
    case "bills": {
      const bill = db.select().from(bills).where(eq(bills.sourceId, sourceId)).get();
      if (!bill) return undefined;
      const lines = db.select().from(billLines).where(eq(billLines.billSourceId, sourceId)).all();
      const bPayments = db.select().from(billPayments).where(eq(billPayments.billSourceId, sourceId)).all();
      return { ...bill, lines, payments: bPayments };
    }
    case "billPayments":
      return db.select().from(billPayments).where(eq(billPayments.sourceId, sourceId)).get();
    case "billVendors":
      return db.select().from(billVendors).where(eq(billVendors.sourceId, sourceId)).get();
    case "creditNotes": {
      const cn = db.select().from(creditNotes).where(eq(creditNotes.sourceId, sourceId)).get();
      if (!cn) return undefined;
      const lines = db
        .select()
        .from(creditNoteLines)
        .where(eq(creditNoteLines.creditNoteSourceId, sourceId))
        .all();
      return { ...cn, lines };
    }
    case "journalEntryAccounts": {
      const acct = db
        .select()
        .from(journalEntryAccounts)
        .where(eq(journalEntryAccounts.sourceId, sourceId))
        .get();
      if (!acct) return undefined;
      const subAccounts = db
        .select()
        .from(journalEntrySubAccounts)
        .where(eq(journalEntrySubAccounts.parentAccountSourceId, sourceId))
        .orderBy(asc(journalEntrySubAccounts.subAccountNumber))
        .all();
      return { ...acct, subAccounts };
    }
    case "journalEntrySubAccounts":
      return db
        .select()
        .from(journalEntrySubAccounts)
        .where(eq(journalEntrySubAccounts.sourceId, sourceId))
        .get();
    case "journalEntryDetails":
      return db.select().from(journalEntryDetails).where(eq(journalEntryDetails.sourceId, sourceId)).get();
    case "manualJournalEntries":
      return db.select().from(manualJournalEntries).where(eq(manualJournalEntries.sourceId, sourceId)).get();
    case "invoiceProfiles":
    case "recurringProfiles":
      return db.select().from(recurringProfiles).where(eq(recurringProfiles.sourceId, sourceId)).get();
    case "retainers":
      return db.select().from(retainers).where(eq(retainers.sourceId, sourceId)).get();
    case "bankConnections": {
      const row = db.select().from(bankConnections).where(eq(bankConnections.sourceId, sourceId)).get();
      return row ? withSafeRaw(row) : undefined;
    }
    case "bankTransactions":
      return db.select().from(bankTransactions).where(eq(bankTransactions.sourceId, sourceId)).get();
    // Never fall back to some other record when the ID is not found: callers use
    // getResource as an existence check before writing.
    case "users": {
      const row = db.select().from(users).where(eq(users.sourceId, sourceId)).get();
      return row ? withSafeRaw(row) : undefined;
    }
    case "businessMemberships":
    case "memberships": {
      const id = Number(sourceId);
      return Number.isInteger(id) && id > 0
        ? db.select().from(memberships).where(eq(memberships.id, id)).get()
        : undefined;
    }
    case "businesses":
      return db.select().from(businesses).where(eq(businesses.sourceId, sourceId)).get();
    case "businessSettings":
      return db.select().from(businessSettings).where(eq(businessSettings.businessSourceId, sourceId)).get();
    case "accounts":
      return db.select().from(accounts).where(eq(accounts.sourceId, sourceId)).get();
    default:
      return db
        .select()
        .from(businessResources)
        .where(and(eq(businessResources.endpointId, resource), eq(businessResources.sourceId, sourceId)))
        .get();
  }
}

export function getRawSourceRecord(db: DatabaseClient, endpointId: string, sourceId: string) {
  const live = isTypedResource(endpointId) ? getResource(db, endpointId, sourceId) : undefined;
  if (live && isRecord(live) && "rawJson" in live && live.rawJson) {
    return {
      endpointId,
      sourceId,
      rawJson: live.rawJson,
    };
  }
  return db
    .select()
    .from(sourceRecords)
    .where(and(eq(sourceRecords.endpointId, endpointId), eq(sourceRecords.sourceId, sourceId)))
    .get();
}

// ----------------------------------------------------------------------------
// Dashboard Summary (multi-currency aggregate used by GET /api/dashboard)
// ----------------------------------------------------------------------------

const MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** Whole days between two YYYY-MM-DD calendar dates (b - a). */
function calendarDaysBetween(a: string, b: string): number {
  const toUtc = (d: string) => Date.UTC(Number(d.slice(0, 4)), Number(d.slice(5, 7)) - 1, Number(d.slice(8, 10)));
  return Math.round((toUtc(b) - toUtc(a)) / 86_400_000);
}

export type DashboardOptions = {
  /**
   * Calendar year for the period widgets: monthly P&L (this year and the one before), spending by
   * category and unbilled time. Default: the current year for P&L, all time for the others.
   */
  year?: number;
};

/**
 * Every dashboard widget in one call, in one currency: counts and totals, outstanding/overdue with
 * aging, monthly P&L, spending by category, unbilled time and bank connections.
 */
export function summarizeDashboard(db: DatabaseClient, requestedCurrency?: string, options: DashboardOptions = {}) {
  const biz = loadReportBusinessInfo(db);
  const baseCurrency = biz.baseCurrency;
  const currency = (requestedCurrency?.trim() || baseCurrency).toUpperCase();
  const today = businessToday(biz);
  const selectedYear = options.year && Number.isInteger(options.year) ? options.year : undefined;
  const thisYear = selectedYear ?? Number(today.slice(0, 4));
  const inSelectedYear = (date: string | null | undefined) => !selectedYear || (date ?? "").startsWith(String(selectedYear));

  const activeClients = db
    .select()
    .from(clients)
    .where(sql`coalesce(${clients.visibilityState}, 0) not in (1, 2)`)
    .all();

  const activeInvoices = db
    .select()
    .from(invoices)
    .where(sql`coalesce(${invoices.visibilityState}, 0) not in (1, 2)`)
    .all();

  const activeEstimates = db
    .select()
    .from(estimates)
    .where(sql`coalesce(${estimates.visibilityState}, 0) not in (1, 2)`)
    .all();

  const activePayments = db
    .select()
    .from(payments)
    .where(sql`coalesce(${payments.visibilityState}, 0) not in (1, 2)`)
    .all();

  const activeExpenses = db
    .select()
    .from(expenses)
    .where(sql`coalesce(${expenses.visibilityState}, 0) not in (1, 2)`)
    .all();

  const byCurrency: Record<
    string,
    {
      overdue: number;
      outstanding: number;
      draft: number;
      paid: number;
      invoicedTotal: number;
      expensesTotal: number;
      paymentsTotal: number;
    }
  > = {};

  const curOf = (c: string | null | undefined) => (c || baseCurrency).toUpperCase();
  const availableCurrencies = Array.from(
    new Set([
      baseCurrency,
      currency,
      ...activeInvoices.map((i) => curOf(i.currencyCode)),
      ...activeExpenses.map((e) => curOf(e.currencyCode)),
      ...activePayments.map((p) => curOf(p.currencyCode)),
    ]),
  ).sort();

  for (const curr of availableCurrencies) {
    const currInvs = activeInvoices.filter((i) => curOf(i.currencyCode) === curr);
    const currExps = activeExpenses.filter((e) => curOf(e.currencyCode) === curr);
    const currPays = activePayments.filter((p) => curOf(p.currencyCode) === curr);

    let overdue = 0;
    let outstanding = 0;
    let draft = 0;
    let paid = 0;
    let invoicedTotal = 0;

    for (const inv of currInvs) {
      const amt = num(inv.amount);
      const out = num(inv.outstanding);
      const paidAmt = num(inv.paidAmount ?? Math.max(0, amt - out));
      const isDraft = inv.status === "draft" || inv.v3Status === "draft" || inv.displayStatus === "draft";
      if (isDraft) {
        draft = addMoney(draft, out || amt);
      } else {
        invoicedTotal = addMoney(invoicedTotal, amt);
        paid = addMoney(paid, paidAmt);
        if (out > 0) {
          outstanding = addMoney(outstanding, out);
          const isOverdue = Boolean(inv.dueDate && inv.dueDate.slice(0, 10) < today);
          if (isOverdue) overdue = addMoney(overdue, out);
        }
      }
    }

    byCurrency[curr] = {
      overdue: round2(overdue),
      outstanding: round2(outstanding),
      draft: round2(draft),
      paid: round2(paid),
      invoicedTotal: round2(invoicedTotal),
      expensesTotal: sumMoney(currExps.map((e) => num(e.amount))),
      paymentsTotal: sumMoney(currPays.map((p) => num(p.amount))),
    };
  }

  const currInvoices = activeInvoices.filter((i) => curOf(i.currencyCode) === currency);
  const currEstimates = activeEstimates.filter((e) => curOf(e.currencyCode) === currency);
  const currPayments = activePayments.filter((p) => curOf(p.currencyCode) === currency);
  const currExpenses = activeExpenses.filter((e) => curOf(e.currencyCode) === currency);
  const emptyTotals = { overdue: 0, outstanding: 0, draft: 0, paid: 0, invoicedTotal: 0, expensesTotal: 0, paymentsTotal: 0 };
  byCurrency[currency] ??= emptyTotals;

  // Aging buckets (days past due, against today in the business timezone) in the selected currency
  const bucketTotals = { "0-30": 0, "31-60": 0, "61-90": 0, "91+": 0 };
  for (const inv of currInvoices) {
    const isDraft = inv.status === "draft" || inv.v3Status === "draft" || inv.displayStatus === "draft";
    const out = num(inv.outstanding);
    if (isDraft || out <= 0) continue;
    const refDateStr = (inv.dueDate || inv.createDate || today).slice(0, 10);
    const days = calendarDaysBetween(refDateStr, today);
    if (days <= 0) continue; // not yet due
    if (days <= 30) bucketTotals["0-30"] = addMoney(bucketTotals["0-30"], out);
    else if (days <= 60) bucketTotals["31-60"] = addMoney(bucketTotals["31-60"], out);
    else if (days <= 90) bucketTotals["61-90"] = addMoney(bucketTotals["61-90"], out);
    else bucketTotals["91+"] = addMoney(bucketTotals["91+"], out);
  }

  const outstandingInvoices = {
    totalOutstanding: byCurrency[currency].outstanding,
    totalOverdue: byCurrency[currency].overdue,
    totalDraft: byCurrency[currency].draft,
    agingBuckets: [
      { label: "1-30 Days", key: "0-30", amount: round2(bucketTotals["0-30"]) },
      { label: "31-60 Days", key: "31-60", amount: round2(bucketTotals["31-60"]) },
      { label: "61-90 Days", key: "61-90", amount: round2(bucketTotals["61-90"]) },
      { label: "91+ Days", key: "91+", amount: round2(bucketTotals["91+"]) },
    ],
  };

  // Monthly Profit & Loss for the current and previous calendar year. Income is net of
  // sales tax and expenses exclude recoverable tax, exactly like the Profit and Loss report.
  const lineTaxMinor = new Map<string, number>();
  for (const l of db
    .select({ invoiceSourceId: invoiceLines.invoiceSourceId, t1: invoiceLines.taxAmount1, t2: invoiceLines.taxAmount2 })
    .from(invoiceLines)
    .all()) {
    lineTaxMinor.set(l.invoiceSourceId, (lineTaxMinor.get(l.invoiceSourceId) ?? 0) + toMinor(num(l.t1)) + toMinor(num(l.t2)));
  }
  const incomeInvoice = (i: (typeof currInvoices)[number]) => {
    const amount = num(i.amount);
    return { amount, netAmount: fromMinor(toMinor(amount) - (lineTaxMinor.get(i.sourceId) ?? 0)) };
  };
  const invoiceById = new Map(activeInvoices.map((i) => [i.sourceId, i]));
  const expenseTaxMinor = loadExpenseTaxMinor(db);
  const costOf = (e: (typeof currExpenses)[number]) =>
    expenseCost(num(e.amount), expenseTaxMinor.get(e.sourceId) ?? 0, biz.expenseTaxRecoverable);
  const sumMinor = (values: number[]) => fromMinor(values.reduce((acc, v) => acc + toMinor(v), 0));
  const buildYearlyPnl = (year: number) =>
    MONTH_NAMES.map((label, idx) => {
      const ym = `${year}-${String(idx + 1).padStart(2, "0")}`;
      const incomeBilled = sumMinor(
        currInvoices
          .filter(
            (i) =>
              i.status !== "draft" &&
              i.v3Status !== "draft" &&
              (i.createDate ?? "").startsWith(ym),
          )
          .map((i) => invoiceIncome(incomeInvoice(i))),
      );
      const cashCollected = sumMinor(
        currPayments
          .filter((p) => (p.date ?? "").startsWith(ym))
          .map((p) => {
            const inv = p.invoiceSourceId ? invoiceById.get(p.invoiceSourceId) : undefined;
            return paymentIncome(num(p.amount), inv ? incomeInvoice(inv) : undefined);
          }),
      );
      const expTotal = sumMinor(currExpenses.filter((e) => (e.date ?? "").startsWith(ym)).map(costOf));
      return {
        month: ym,
        label,
        incomeBilled,
        cashCollected,
        expenses: expTotal,
        netProfit: addMoney(incomeBilled, -expTotal),
        cashNetProfit: addMoney(cashCollected, -expTotal),
      };
    });

  const pnlThisYear = buildYearlyPnl(thisYear);
  const pnlLastYear = buildYearlyPnl(thisYear - 1);

  // Top Spending Categories in selected currency
  const categories = db.select().from(expenseCategories).all();
  const catMap = new Map(categories.map((c) => [c.sourceId, c.category ?? "Uncategorized"]));
  const catSums = new Map<string, { categoryId: string; categoryName: string; amount: number }>();

  const periodExpenses = currExpenses.filter((e) => inSelectedYear(e.date));
  for (const exp of periodExpenses) {
    const catId = exp.categorySourceId || "uncategorized";
    const catName = catMap.get(catId) ?? "Uncategorized";
    const entry = catSums.get(catId) ?? { categoryId: catId, categoryName: catName, amount: 0 };
    entry.amount = addMoney(entry.amount, num(exp.amount));
    catSums.set(catId, entry);
  }

  const totalSpending = sumMoney(periodExpenses.map((e) => num(e.amount)));
  const spendingByCategory = Array.from(catSums.values())
    .sort((a, b) => b.amount - a.amount)
    .map((item) => ({
      categoryId: item.categoryId,
      categoryName: item.categoryName,
      amount: round2(item.amount),
      percentage: totalSpending > 0 ? round2((item.amount / totalSpending) * 100) : 0,
    }));

  // Unbilled Time
  const unbilledRows = db
    .select()
    .from(timeEntries)
    .where(sql`coalesce(${timeEntries.billed}, 0) = 0 and coalesce(${timeEntries.billable}, 1) != 0`)
    .all()
    .filter((te) => inSelectedYear(te.startedAt));

  const allProjects = db.select().from(projects).all();
  const projRateMap = new Map(allProjects.map((p) => [p.sourceId, num(p.rateAmount || p.flatRate)]));
  const allSvcRates = db.select().from(serviceRates).all();
  const svcRateMap = new Map(allSvcRates.map((sr) => [sr.serviceSourceId, num(sr.amount)]));
  const allTasks = db.select().from(tasks).all();
  const taskRateMap = new Map(allTasks.map((tk) => [tk.sourceId, num(tk.rateAmount)]));

  let totalSeconds = 0;
  let unratedSeconds = 0;
  let billableAmount = 0;
  for (const te of unbilledRows) {
    const dur = Number(te.duration ?? 0);
    totalSeconds += dur;
    const rate =
      (te.projectSourceId ? projRateMap.get(te.projectSourceId) : 0) ||
      (te.serviceSourceId ? svcRateMap.get(te.serviceSourceId) : 0) ||
      (te.taskSourceId ? taskRateMap.get(te.taskSourceId) : 0) ||
      0;
    if (rate > 0) billableAmount = addMoney(billableAmount, round2((dur / 3600) * rate));
    else unratedSeconds += dur;
  }

  const unbilledTime = {
    totalSeconds,
    totalHours: round2(totalSeconds / 3600),
    billableAmount: round2(billableAmount),
    /** Unbilled seconds with no project/service/task rate; not valued in billableAmount. */
    unratedSeconds,
    entriesCount: unbilledRows.length,
  };

  const bankConnectionsRows = db.select().from(bankConnections).all().map(withSafeRaw);

  return {
    currency,
    /** The year of `profitAndLoss.months`; also filters spending and unbilled time when requested. */
    year: thisYear,
    availableCurrencies,
    clients: { count: activeClients.length },
    invoices: {
      count: currInvoices.length,
      total: sumMoney(currInvoices.map((i) => num(i.amount))),
    },
    estimates: {
      count: currEstimates.length,
      total: sumMoney(currEstimates.map((e) => num(e.amount))),
    },
    payments: {
      count: currPayments.length,
      total: sumMoney(currPayments.map((p) => num(p.amount))),
    },
    expenses: {
      count: currExpenses.length,
      total: sumMoney(currExpenses.map((e) => num(e.amount))),
    },
    byCurrency,
    outstandingInvoices,
    profitAndLoss: {
      [String(thisYear)]: pnlThisYear,
      [String(thisYear - 1)]: pnlLastYear,
      months: pnlThisYear,
    },
    spendingByCategory,
    unbilledTime,
    bankConnections: bankConnectionsRows,
    resources: db
      .select({
        endpointId: sourceRecords.endpointId,
        count: sql<number>`count(*)`,
      })
      .from(sourceRecords)
      .groupBy(sourceRecords.endpointId)
      .all(),
  };
}

// ----------------------------------------------------------------------------
// Next Sequential ID & Document Number Generators
// ----------------------------------------------------------------------------

/** 20 random base-36 characters (about 100 bits). */
function randomSlugSuffix(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  return Array.from(bytes, (b) => (b % 36).toString(36)).join("");
}

/** Next sequential numeric source ID for a table (max + 1, starting at 1). */
function nextNumericSourceId(db: DatabaseClient, table: { sourceId: unknown }): string {
  const row = db
    .select({ max: sql<number>`max(cast(${table.sourceId as never} as integer))` })
    .from(table as never)
    .get() as { max: number | null } | undefined;
  const currentMax = Number(row?.max ?? 0);
  return String((Number.isFinite(currentMax) ? Math.max(currentMax, 0) : 0) + 1);
}

/** Default document theme colour from business settings (empty when not configured). */
/** The business's date format setting, when one is set; nothing otherwise (documents then use the locale). */
function businessDateFormat(db: DatabaseClient): { date_format?: string } {
  const business = readSettings(db).business as Record<string, unknown> | undefined;
  const format = typeof business?.dateFormat === "string" ? business.dateFormat.trim() : "";
  return format ? { date_format: format } : {};
}

function defaultThemeColor(db: DatabaseClient): string {
  return db.select({ c: businessSettings.themePrimaryColor }).from(businessSettings).limit(1).get()?.c ?? "";
}

export function nextInvoiceNumber(db: DatabaseClient): string {
  const row = db.select({ max: sql<number>`max(cast(${invoices.invoiceNumber} as integer))` }).from(invoices).get();
  return String((row?.max ?? 0) + 1).padStart(7, "0");
}

export function nextEstimateNumber(db: DatabaseClient): string {
  const row = db.select({ max: sql<number>`max(cast(${estimates.estimateNumber} as integer))` }).from(estimates).get();
  return String((row?.max ?? 0) + 1).padStart(7, "0");
}

function nextCreditNumber(db: DatabaseClient): string {
  const row = db.select({ max: sql<number>`max(cast(${creditNotes.creditNumber} as integer))` }).from(creditNotes).get();
  return String((row?.max ?? 0) + 1).padStart(7, "0");
}

// ----------------------------------------------------------------------------
// Line Item Normalization & Math (Invoices & Estimates)
// ----------------------------------------------------------------------------

type NormalizedLineItem = {
  position: number;
  lineType: string;
  name: string | null;
  description: string | null;
  qty: number;
  unitCost: number;
  lineSubtotal: number;
  taxName1: string | null;
  taxRate1: number;
  taxAmount1: number;
  taxName2: string | null;
  taxRate2: number;
  taxAmount2: number;
  compoundedTax: boolean;
  modernTimeEntries: string[];
  expenseSourceId: string | null;
  itemSourceId: string | null;
  taskSourceId: string | null;
};

function computeDocumentLinesAndTotals(body: Body, fallbackAmount?: unknown) {
  const rawLines = Array.isArray(body.lines) ? (body.lines as Array<Record<string, unknown>>) : [];
  const discountRate = num(
    body.discountValue ?? body.discount_value ?? (isRecord(body.discount) ? body.discount.rate : 0),
  );

  const parsedLines = rawLines
    .map((l, idx) => {
      const qty = num(l.qty ?? l.quantity ?? 1);
      const unitCost = num(l.unitCost ?? l.unit_cost ?? l.unitCostAmount ?? l.rate ?? 0);
      const lineSubtotal = round2(qty * unitCost);
      const taxName1 = str(l.taxName1 ?? l.tax_name_1);
      // The editor sends the explicit percent (taxPercent1); FreshBooks-shaped lines carry it in taxAmount1.
      const taxRate1 = num(l.taxPercent1 ?? l.taxRate1 ?? l.tax_rate_1 ?? l.taxAmount1 ?? 0);
      const taxName2 = str(l.taxName2 ?? l.tax_name_2);
      const taxRate2 = num(l.taxPercent2 ?? l.taxRate2 ?? l.tax_rate_2 ?? l.taxAmount2 ?? 0);
      const compoundedTax = Boolean(l.compoundedTax ?? l.compounded_tax);
      const modernTimeEntries = Array.isArray(l.modernTimeEntries ?? l.modern_time_entries)
        ? ((l.modernTimeEntries ?? l.modern_time_entries) as unknown[]).map((x) =>
            isRecord(x) ? String(x.id ?? x.sourceId) : String(x),
          )
        : [];
      return {
        position: idx + 1,
        lineType: String(l.lineType ?? l.type ?? "0"),
        name: str(l.name),
        description: str(l.description),
        qty,
        unitCost,
        lineSubtotal,
        taxName1,
        taxRate1,
        taxName2,
        taxRate2,
        compoundedTax,
        modernTimeEntries,
        expenseSourceId: str(l.expenseSourceId ?? (l.expenseid && Number(l.expenseid) > 0 ? l.expenseid : null)),
        itemSourceId: str(l.itemSourceId ?? l.itemid),
        taskSourceId: str(l.taskSourceId ?? (l.taskno && Number(l.taskno) > 0 ? l.taskno : l.taskid)),
      };
    })
    .filter((l) => l.name || l.description || l.lineSubtotal !== 0 || l.unitCost !== 0);

  if (parsedLines.length === 0 && fallbackAmount !== undefined && num(fallbackAmount) > 0) {
    const amt = round2(num(fallbackAmount));
    parsedLines.push({
      position: 1,
      lineType: "0",
      name: str(body.description ?? body.name) ?? "Services",
      description: str(body.notes),
      qty: 1,
      unitCost: amt,
      lineSubtotal: amt,
      taxName1: null,
      taxRate1: 0,
      taxName2: null,
      taxRate2: 0,
      compoundedTax: false,
      modernTimeEntries: [],
      expenseSourceId: null,
      itemSourceId: null,
      taskSourceId: null,
    });
  }

  // Money is computed in integer minor units (cents). Rounding strategy:
  //  - each line subtotal (qty × unit cost) is rounded once to the cent;
  //  - the document discount is rounded once, then allocated across lines in whole
  //    cents (largest remainder) so the line taxable amounts add up exactly;
  //  - tax is calculated and rounded per line and per tax (half away from zero);
  //  - totals are exact sums of those rounded parts.
  const lineMinor = parsedLines.map((l) => toMinor(l.lineSubtotal));
  const subtotalMinor = lineMinor.reduce((a, b) => a + b, 0);
  const subtotal = fromMinor(subtotalMinor);
  const explicitDiscount =
    body.discountTotal !== undefined || body.discount_total !== undefined
      ? Math.abs(num(body.discountTotal ?? body.discount_total))
      : 0;
  const discountMinor = Math.min(
    Math.max(0, subtotalMinor),
    discountRate > 0 ? Math.round((subtotalMinor * discountRate) / 100) : toMinor(explicitDiscount),
  );
  const discountAmount = fromMinor(discountMinor);

  // Allocate the discount across lines proportionally, in whole cents.
  const lineDiscountMinor = lineMinor.map(() => 0);
  if (discountMinor > 0 && subtotalMinor > 0) {
    const exact = lineMinor.map((m) => (m * discountMinor) / subtotalMinor);
    const floors = exact.map((x) => Math.floor(x));
    let remaining = discountMinor - floors.reduce((a, b) => a + b, 0);
    const order = exact.map((x, i) => ({ i, r: x - Math.floor(x) })).sort((a, b) => b.r - a.r);
    for (const { i } of order) {
      if (remaining <= 0) break;
      floors[i] += 1;
      remaining -= 1;
    }
    floors.forEach((f, i) => (lineDiscountMinor[i] = f));
  }

  const roundTax = (baseMinor: number, rate: number) => {
    const v = (baseMinor * rate) / 100;
    return Math.sign(v) * Math.round(Math.abs(v));
  };
  let taxTotalMinor = 0;
  const lines: NormalizedLineItem[] = parsedLines.map((l, i) => {
    const taxableMinor = lineMinor[i] - lineDiscountMinor[i];
    const tax1Minor = roundTax(taxableMinor, l.taxRate1);
    const tax2Minor = roundTax(l.compoundedTax ? taxableMinor + tax1Minor : taxableMinor, l.taxRate2);
    taxTotalMinor += tax1Minor + tax2Minor;
    return {
      ...l,
      lineSubtotal: fromMinor(lineMinor[i]),
      taxAmount1: fromMinor(tax1Minor),
      taxAmount2: fromMinor(tax2Minor),
    };
  });

  const taxTotal = fromMinor(taxTotalMinor);
  const totalAmount = fromMinor(Math.max(0, subtotalMinor - discountMinor + taxTotalMinor));

  return {
    lines,
    subtotal,
    discountRate,
    discountAmount,
    taxTotal,
    totalAmount,
  };
}

// ----------------------------------------------------------------------------
// Balance & Status Propagation Helpers
// ----------------------------------------------------------------------------

export function recomputeInvoiceBalances(db: DatabaseClient, invoiceSourceId: string) {
  const baseCurrency = loadReportBusinessInfo(db).baseCurrency;
  const inv = db.select().from(invoices).where(eq(invoices.sourceId, invoiceSourceId)).get();
  if (!inv) return null;

  const activePays = db
    .select()
    .from(payments)
    .where(and(eq(payments.invoiceSourceId, invoiceSourceId), sql`${payments.visibilityState} IS NOT 1`))
    .orderBy(desc(payments.date), desc(payments.id))
    .all();

  const totalAmount = round2(num(inv.amount));
  const paidAmount = round2(activePays.reduce((s, p) => s + num(p.amount), 0));
  const outstandingAmount = round2(Math.max(0, totalAmount - paidAmount));
  const currency = inv.currencyCode || baseCurrency;
  const today = businessToday(loadReportBusinessInfo(db));
  const isOverdue = Boolean(inv.dueDate && inv.dueDate < today);

  let paymentStatus: string;
  let v3Status: string;
  let statusStr: string;
  let statusInt: number;
  let displayStatus = inv.displayStatus || "sent";
  let datePaid: string | null = inv.datePaid;

  if (paidAmount > 0 && outstandingAmount <= 0) {
    paymentStatus = "paid";
    v3Status = "paid";
    statusStr = "paid";
    statusInt = 4;
    if (displayStatus === "draft") displayStatus = "sent";
    datePaid = activePays[0]?.date ?? inv.datePaid ?? today;
  } else if (paidAmount > 0 && outstandingAmount > 0) {
    paymentStatus = "partial";
    v3Status = isOverdue ? "overdue" : "partial";
    statusStr = v3Status;
    if (displayStatus === "draft") displayStatus = "sent";
    statusInt = displayStatus === "viewed" ? 3 : 2;
    datePaid = null;
  } else {
    paymentStatus = "unpaid";
    const wasDraft = inv.status === "draft" || inv.v3Status === "draft" || inv.displayStatus === "draft";
    if (wasDraft) {
      displayStatus = "draft";
      v3Status = "draft";
      statusStr = "draft";
      statusInt = 1;
    } else {
      if (displayStatus !== "viewed") displayStatus = "sent";
      v3Status = isOverdue ? "overdue" : displayStatus;
      statusStr = v3Status;
      statusInt = displayStatus === "viewed" ? 3 : 2;
    }
    datePaid = null;
  }

  const raw = isRecord(inv.rawJson) ? { ...inv.rawJson } : {};
  const updatedTs = fbTimestamp();
  raw.amount = moneyObj(totalAmount, currency);
  raw.paid = moneyObj(paidAmount, currency);
  raw.net_paid_amount = moneyObj(paidAmount, currency);
  raw.outstanding = moneyObj(outstandingAmount, currency);
  raw.payment_status = paymentStatus;
  raw.v3_status = v3Status;
  raw.display_status = displayStatus;
  raw.status = statusInt;
  raw.date_paid = datePaid;
  raw.updated = updatedTs;

  db.update(invoices)
    .set({
      paidAmount: fmt2(paidAmount),
      netPaidAmount: fmt2(paidAmount),
      outstanding: fmt2(outstandingAmount),
      paymentStatus,
      v3Status,
      displayStatus,
      status: statusStr,
      datePaid,
      updatedAt: updatedTs,
      rawJson: raw,
    })
    .where(eq(invoices.sourceId, invoiceSourceId))
    .run();

  if (inv.clientSourceId) {
    recomputeClientBalances(db, inv.clientSourceId);
  }

  return getResource(db, "invoices", invoiceSourceId);
}

export function recomputeCreditNoteBalance(db: DatabaseClient, creditNoteSourceId: string) {
  const baseCurrency = loadReportBusinessInfo(db).baseCurrency;
  const cn = db.select().from(creditNotes).where(eq(creditNotes.sourceId, creditNoteSourceId)).get();
  if (!cn) return null;

  const creditPays = db
    .select()
    .from(payments)
    .where(and(eq(payments.creditNoteSourceId, creditNoteSourceId), sql`${payments.visibilityState} IS NOT 1`))
    .all();

  const totalCredit = round2(num(cn.amount));
  const usedAmount = round2(creditPays.reduce((s, p) => s + num(p.amount), 0));
  const remainingAmount = round2(Math.max(0, totalCredit - usedAmount));
  const currency = cn.currencyCode || baseCurrency;

  const raw = isRecord(cn.rawJson) ? { ...cn.rawJson } : {};
  raw.amount = moneyObj(totalCredit, currency);
  raw.paid = moneyObj(remainingAmount, currency);

  db.update(creditNotes)
    .set({
      paidAmount: fmt2(usedAmount),
      remainingAmount: fmt2(remainingAmount),
      rawJson: raw,
    })
    .where(eq(creditNotes.sourceId, creditNoteSourceId))
    .run();

  if (cn.clientSourceId) {
    recomputeClientBalances(db, cn.clientSourceId);
  }
  return getResource(db, "creditNotes", creditNoteSourceId);
}

export function recomputeClientBalances(db: DatabaseClient, clientSourceId: string) {
  const baseCurrency = loadReportBusinessInfo(db).baseCurrency;
  const client = db.select().from(clients).where(eq(clients.sourceId, clientSourceId)).get();
  if (!client) return null;

  const activeInvs = db
    .select()
    .from(invoices)
    .where(eq(invoices.clientSourceId, clientSourceId))
    .all()
    .filter((i) => (i.visibilityState ?? 0) === 0);

  const activeCredits = db
    .select()
    .from(creditNotes)
    .where(eq(creditNotes.clientSourceId, clientSourceId))
    .all()
    .filter((c) => (c.visibilityState ?? 0) === 0);

  const today = businessToday(loadReportBusinessInfo(db));
  const defaultCurr = client.currencyCode || baseCurrency;

  const draftByCurr = new Map<string, number>();
  const outByCurr = new Map<string, number>();
  const overdueByCurr = new Map<string, number>();
  const grandByCurr = new Map<string, number>();
  const creditByCurr = new Map<string, number>();

  for (const inv of activeInvs) {
    const curr = inv.currencyCode || defaultCurr;
    const amt = num(inv.amount);
    const out = num(inv.outstanding);
    const isDraft = inv.status === "draft" || inv.v3Status === "draft" || inv.displayStatus === "draft";
    if (isDraft) {
      draftByCurr.set(curr, (draftByCurr.get(curr) ?? 0) + (out || amt));
    } else {
      grandByCurr.set(curr, (grandByCurr.get(curr) ?? 0) + amt);
      if (out > 0) {
        outByCurr.set(curr, (outByCurr.get(curr) ?? 0) + out);
        const isOverdue =
          inv.v3Status === "overdue" ||
          inv.status === "overdue" ||
          Boolean(inv.dueDate && inv.dueDate < today);
        if (isOverdue) {
          overdueByCurr.set(curr, (overdueByCurr.get(curr) ?? 0) + out);
        }
      }
    }
  }

  for (const cn of activeCredits) {
    const curr = cn.currencyCode || defaultCurr;
    const rem = num(cn.remainingAmount ?? cn.amount);
    if (rem > 0) {
      creditByCurr.set(curr, (creditByCurr.get(curr) ?? 0) + rem);
    }
  }

  const toBalanceArray = (map: Map<string, number>, includeZeroDefault = false) => {
    if (map.size === 0 && includeZeroDefault) {
      return [{ amount: moneyObj(0, defaultCurr) }];
    }
    return Array.from(map.entries()).map(([code, val]) => ({
      amount: moneyObj(val, code),
    }));
  };

  const outstandingBalance = toBalanceArray(outByCurr, true);
  const overdueBalance = toBalanceArray(overdueByCurr, false);
  const draftBalance = toBalanceArray(draftByCurr, false);
  const creditBalance = toBalanceArray(creditByCurr, true);
  const grandTotalBalance = toBalanceArray(grandByCurr, true);

  const raw = isRecord(client.rawJson) ? { ...client.rawJson } : {};
  raw.outstanding_balance = outstandingBalance;
  raw.overdue_balance = overdueBalance;
  raw.draft_balance = draftBalance;
  raw.credit_balance = creditBalance;
  raw.grand_total_balance = grandTotalBalance;

  db.update(clients)
    .set({
      outstandingBalanceJson: outstandingBalance,
      overdueBalanceJson: overdueBalance,
      draftBalanceJson: draftBalance,
      creditBalanceJson: creditBalance,
      grandTotalBalanceJson: grandTotalBalance,
      rawJson: raw,
    })
    .where(eq(clients.sourceId, clientSourceId))
    .run();

  return getResource(db, "clients", clientSourceId);
}

export function recomputeProjectTotals(db: DatabaseClient, projectSourceId: string) {
  const proj = db.select().from(projects).where(eq(projects.sourceId, projectSourceId)).get();
  if (!proj) return null;

  const entries = db
    .select()
    .from(timeEntries)
    .where(eq(timeEntries.projectSourceId, projectSourceId))
    .all();

  const loggedDuration = entries
    .filter((e) => e.isLogged !== false)
    .reduce((s, e) => s + Number(e.duration ?? 0), 0);

  const billableEntries = entries.filter((e) => e.billable !== false);
  const billedEntries = billableEntries.filter((e) => e.billed);
  const billedStatus =
    billableEntries.length > 0 && billedEntries.length === billableEntries.length
      ? "billed"
      : billedEntries.length > 0
        ? "partially_billed"
        : "unbilled";

  const raw = isRecord(proj.rawJson) ? { ...proj.rawJson } : {};
  raw.logged_duration = loggedDuration;
  raw.billed_status = billedStatus;

  db.update(projects)
    .set({
      loggedDuration,
      billedStatus,
      rawJson: raw,
    })
    .where(eq(projects.sourceId, projectSourceId))
    .run();

  return getResource(db, "projects", projectSourceId);
}

// ----------------------------------------------------------------------------
// Create / Update / Delete Typed Resources (All 30+ Resources)
// ----------------------------------------------------------------------------

// ----------------------------------------------------------------------------
// Transactions
// ----------------------------------------------------------------------------

const transactionDepth = new WeakMap<object, number>();

/**
 * Runs `fn` inside one database transaction (better-sqlite3 locally, transactionSync on
 * Durable Object storage). Nested calls join the outer transaction. `fn` must be synchronous.
 */
export function inTransaction<T>(db: DatabaseClient, fn: () => T): T {
  const depth = transactionDepth.get(db) ?? 0;
  if (depth > 0) return fn();
  transactionDepth.set(db, depth + 1);
  try {
    return db.transaction(() => fn());
  } finally {
    transactionDepth.set(db, depth);
  }
}

/**
 * Business-wide default for expense tax entry (Settings → Finance `expenseAmountsIncludeTax`, stored
 * under raw_json.settings.finance). Older installs kept it at the top level of raw_json. Default: true.
 */
function expenseAmountsIncludeTax(db: DatabaseClient): boolean {
  const finance = readSettings(db).finance;
  const fromSettings = isRecord(finance) ? finance.expenseAmountsIncludeTax : undefined;
  if (fromSettings !== undefined) return fromSettings !== false;
  const raw = db.select({ rawJson: businessSettings.rawJson }).from(businessSettings).limit(1).get()?.rawJson;
  return !(isRecord(raw) && raw.expenseAmountsIncludeTax === false);
}

/** Transactional entry point: every statement of the write commits or rolls back together. */
export function createTypedResource(db: DatabaseClient, resource: ResourceName, rawBody: Body, options: ResourceWriteOptions = {}) {
  validateResourceBody(unwrapBody(rawBody));
  return inTransaction(db, () => createTypedResourceImpl(db, resource, rawBody, options));
}

function createTypedResourceImpl(db: DatabaseClient, resource: ResourceName, rawBody: Body, options: ResourceWriteOptions) {
  const body = unwrapBody(rawBody);
  const actor = options.actor ?? null;
  const nowIso = new Date().toISOString();
  const nowFb = fbTimestamp();
  const biz = loadReportBusinessInfo(db);
  const today = businessToday(biz);
  const baseCurrency = biz.baseCurrency;
  const accountingSystemId = biz.accountingSystemId;
  const businessSourceId = biz.businessSourceId;

  switch (resource) {
    case "clients": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, clients);
      const numId = Number(sourceId) || 0;
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const organization = str(body.organization) ?? "";
      const firstName = str(body.firstName ?? body.fname) ?? "";
      const lastName = str(body.lastName ?? body.lname) ?? "";
      const email = str(body.email) ?? "";
      const busPhone = str(body.busPhone ?? body.bus_phone ?? body.phone) ?? "";
      const mobPhone = str(body.mobPhone ?? body.mob_phone) ?? "";
      const pStreet = str(body.pStreet ?? body.p_street ?? body.street) ?? "";
      const pStreet2 = str(body.pStreet2 ?? body.p_street2 ?? body.street2) ?? "";
      const pCity = str(body.pCity ?? body.p_city ?? body.city) ?? "";
      const pProvince = str(body.pProvince ?? body.p_province ?? body.province) ?? "";
      const pCode = str(body.pCode ?? body.p_code ?? body.postalCode) ?? "";
      const pCountry = str(body.pCountry ?? body.p_country ?? body.country) ?? "";

      const zeroBal = [{ amount: moneyObj(0, currency) }];
      const rawJson = {
        id: numId,
        userid: numId,
        accounting_systemid: accountingSystemId,
        organization,
        fname: firstName,
        lname: lastName,
        email,
        bus_phone: busPhone,
        mob_phone: mobPhone,
        home_phone: str(body.homePhone ?? body.home_phone),
        fax: str(body.fax) ?? "",
        p_street: pStreet,
        p_street2: pStreet2,
        p_city: pCity,
        p_province: pProvince,
        p_code: pCode,
        p_country: pCountry,
        s_street: str(body.sStreet ?? body.s_street) ?? "",
        s_street2: str(body.sStreet2 ?? body.s_street2) ?? "",
        s_city: str(body.sCity ?? body.s_city) ?? "",
        s_province: str(body.sProvince ?? body.s_province) ?? "",
        s_code: str(body.sCode ?? body.s_code) ?? "",
        s_country: str(body.sCountry ?? body.s_country) ?? "",
        currency_code: currency,
        language: str(body.language) ?? "en",
        vat_name: str(body.vatName ?? body.vat_name),
        vat_number: str(body.vatNumber ?? body.vat_number) ?? "",
        note: str(body.note ?? body.notes),
        allow_late_fees: Boolean(body.allowLateFees ?? body.allow_late_fees ?? false),
        allow_late_notifications: Boolean(body.allowLateNotifications ?? body.allow_late_notifications ?? false),
        role: "client",
        vis_state: 0,
        signup_date: nowFb,
        updated: nowFb,
        outstanding_balance: zeroBal,
        overdue_balance: [],
        credit_balance: zeroBal,
        draft_balance: [],
        grand_total_balance: zeroBal,
      };

      db.insert(clients)
        .values({
          sourceId,
          organization: str(organization),
          firstName: str(firstName),
          lastName: str(lastName),
          email: str(email),
          phone: str(busPhone || mobPhone),
          busPhone: str(busPhone),
          mobPhone: str(mobPhone),
          pStreet: str(pStreet),
          pStreet2: str(pStreet2),
          pCity: str(pCity),
          pProvince: str(pProvince),
          pCode: str(pCode),
          pCountry: str(pCountry),
          vatName: str(body.vatName ?? body.vat_name),
          vatNumber: str(body.vatNumber ?? body.vat_number),
          note: str(body.note ?? body.notes),
          language: str(body.language) ?? "en",
          allowLateFees: Boolean(body.allowLateFees ?? body.allow_late_fees ?? false),
          allowLateNotifications: Boolean(body.allowLateNotifications ?? body.allow_late_notifications ?? false),
          outstandingBalanceJson: zeroBal,
          overdueBalanceJson: [],
          creditBalanceJson: zeroBal,
          draftBalanceJson: [],
          grandTotalBalanceJson: zeroBal,
          signupDate: nowFb,
          currencyCode: currency,
          visibilityState: 0,
          updatedAt: nowFb,
          rawJson,
        })
        .run();

      if (firstName || lastName || email || busPhone) {
        db.insert(clientContacts)
          .values({
            clientSourceId: sourceId,
            sourceId: "primary",
            firstName: str(firstName),
            lastName: str(lastName),
            email: str(email),
            phone: str(busPhone),
            mobilePhone: str(mobPhone),
            isPrimary: true,
            rawJson: { contactid: -1, userid: numId, fname: firstName, lname: lastName, email },
          })
          .onConflictDoNothing()
          .run();
      }

      return getResource(db, "clients", sourceId);
    }

    case "invoices": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, invoices);
      const numId = Number(sourceId) || 0;
      const clientSourceId = str(body.clientSourceId ?? body.customerid ?? body.clientid);
      const clientRow = clientSourceId
        ? db.select().from(clients).where(eq(clients.sourceId, clientSourceId)).get()
        : undefined;
      const currency = str(body.currencyCode ?? body.currency_code ?? clientRow?.currencyCode) ?? baseCurrency;
      const invoiceNumber = str(body.invoiceNumber ?? body.invoice_number) ?? nextInvoiceNumber(db);
      const createDate = str(body.createDate ?? body.create_date) ?? today;
      const dueDate = str(body.dueDate ?? body.due_date) ?? createDate;

      const math = computeDocumentLinesAndTotals(body, body.amount);
      const reqStatus = String(body.status ?? body.v3Status ?? body.displayStatus ?? "draft").toLowerCase();
      const isSent = reqStatus === "sent" || reqStatus === "2" || reqStatus === "viewed" || reqStatus === "3";
      const isOverdue = isSent && dueDate < today;
      const displayStatus = isSent ? (reqStatus === "viewed" || reqStatus === "3" ? "viewed" : "sent") : "draft";
      const v3Status = isSent ? (isOverdue ? "overdue" : displayStatus) : "draft";
      const statusInt = displayStatus === "viewed" ? 3 : isSent ? 2 : 1;

      const rawLines = math.lines.map((l) => ({
        lineid: l.position,
        invoiceid: numId,
        taskno: l.position,
        type: Number(l.lineType) || 0,
        name: l.name ?? "",
        description: l.description ?? "",
        qty: String(l.qty),
        unit_cost: moneyObj(l.unitCost, currency),
        amount: moneyObj(l.lineSubtotal, currency),
        discount: { amount: moneyObj(0, currency), rate: "0", type: "percent" },
        taxName1: l.taxName1,
        taxAmount1: String(l.taxRate1),
        taxNumber1: null,
        taxName2: l.taxName2,
        taxAmount2: String(l.taxRate2),
        taxNumber2: null,
        compounded_tax: l.compoundedTax,
        modern_time_entries: l.modernTimeEntries,
        expenseid: l.expenseSourceId ? Number(l.expenseSourceId) || 0 : 0,
        updated: nowFb,
      }));

      const presentation = isRecord(body.presentation ?? body.presentationJson)
        ? (body.presentation ?? body.presentationJson)
        : {
            invoiceid: numId,
            theme_primary_color: defaultThemeColor(db),
            theme_font_name: "modern",
            theme_layout: "simple",
            ...businessDateFormat(db),
          };

      const description =
        str(body.description) ?? math.lines[0]?.description ?? math.lines[0]?.name ?? "";
      const projectSourceId = str(body.projectSourceId ?? body.project_id ?? body.projectid);

      const rawJson = {
        id: numId,
        invoiceid: numId,
        projectSourceId,
        project_id: projectSourceId ? Number(projectSourceId) || projectSourceId : null,
        accountid: accountingSystemId,
        accounting_systemid: accountingSystemId,
        invoice_number: invoiceNumber,
        customerid: clientSourceId ? Number(clientSourceId) || 0 : 0,
        ownerid: 1,
        estimateid: body.estimateSourceId ? Number(body.estimateSourceId) || 0 : 0,
        sentid: isSent ? 1 : 0,
        status: statusInt,
        display_status: displayStatus,
        v3_status: v3Status,
        payment_status: "unpaid",
        create_date: createDate,
        created_at: nowFb,
        due_date: dueDate,
        date_paid: null,
        updated: nowFb,
        currency_code: currency,
        language: "en",
        amount: moneyObj(math.totalAmount, currency),
        paid: moneyObj(0, currency),
        net_paid_amount: moneyObj(0, currency),
        outstanding: moneyObj(math.totalAmount, currency),
        discount_value: String(math.discountRate),
        discount_total: moneyObj(math.discountAmount > 0 ? -math.discountAmount : 0, currency),
        po_number: str(body.poNumber ?? body.po_number),
        description,
        notes: str(body.notes) ?? "",
        terms: str(body.terms) ?? "",
        organization: str(body.organization) ?? clientRow?.organization ?? "",
        current_organization: str(body.organization) ?? clientRow?.organization ?? "",
        fname: str(body.firstName ?? body.fname) ?? clientRow?.firstName ?? "",
        lname: str(body.lastName ?? body.lname) ?? clientRow?.lastName ?? "",
        street: str(body.street) ?? clientRow?.pStreet ?? "",
        street2: str(body.street2) ?? clientRow?.pStreet2 ?? "",
        city: str(body.city) ?? clientRow?.pCity ?? "",
        province: str(body.province) ?? clientRow?.pProvince ?? "",
        code: str(body.code) ?? clientRow?.pCode ?? "",
        country: str(body.country) ?? clientRow?.pCountry ?? "",
        vat_name: str(body.vatName ?? body.vat_name) ?? clientRow?.vatName ?? null,
        vat_number: str(body.vatNumber ?? body.vat_number) ?? clientRow?.vatNumber ?? "",
        ext_archive: 0,
        vis_state: 0,
        lines: rawLines,
        presentation,
        contacts: clientRow?.email
          ? [{ contactid: -1, email: clientRow.email, fname: clientRow.firstName ?? "", lname: clientRow.lastName ?? "", invoiceid: numId, userid: Number(clientRow.sourceId) || 0 }]
          : [],
      };

      db.insert(invoices)
        .values({
          sourceId,
          clientSourceId,
          invoiceNumber,
          status: v3Status,
          displayStatus,
          v3Status,
          paymentStatus: "unpaid",
          description: str(description),
          notes: str(body.notes),
          terms: str(body.terms),
          poNumber: str(body.poNumber ?? body.po_number),
          discountValue: String(math.discountRate),
          discountTotal: fmt2(math.discountAmount > 0 ? -math.discountAmount : 0),
          currencyCode: currency,
          amount: fmt2(math.totalAmount),
          paidAmount: "0.00",
          netPaidAmount: "0.00",
          outstanding: fmt2(math.totalAmount),
          createDate,
          dueDate,
          datePaid: null,
          estimateSourceId: str(body.estimateSourceId ?? body.estimateid),
          sentId: isSent ? "1" : "0",
          organization: str(body.organization) ?? clientRow?.organization ?? null,
          firstName: str(body.firstName ?? body.fname) ?? clientRow?.firstName ?? null,
          lastName: str(body.lastName ?? body.lname) ?? clientRow?.lastName ?? null,
          street: str(body.street) ?? clientRow?.pStreet ?? null,
          street2: str(body.street2) ?? clientRow?.pStreet2 ?? null,
          city: str(body.city) ?? clientRow?.pCity ?? null,
          province: str(body.province) ?? clientRow?.pProvince ?? null,
          code: str(body.code) ?? clientRow?.pCode ?? null,
          country: str(body.country) ?? clientRow?.pCountry ?? null,
          vatName: str(body.vatName ?? body.vat_name) ?? clientRow?.vatName ?? null,
          vatNumber: str(body.vatNumber ?? body.vat_number) ?? clientRow?.vatNumber ?? null,
          presentationJson: presentation,
          contactsJson: rawJson.contacts,
          updatedAt: nowFb,
          visibilityState: 0,
          rawJson,
        })
        .run();

      for (let i = 0; i < math.lines.length; i++) {
        const l = math.lines[i];
        db.insert(invoiceLines)
          .values({
            invoiceSourceId: sourceId,
            sourceId: String(l.position),
            position: l.position,
            lineType: l.lineType,
            name: l.name,
            description: l.description,
            quantity: String(l.qty),
            unitCostAmount: fmt2(l.unitCost),
            unitCostCurrencyCode: currency,
            amount: fmt2(l.lineSubtotal),
            currencyCode: currency,
            taxName1: l.taxName1,
            taxRate1: String(l.taxRate1),
            taxAmount1: fmt2(l.taxAmount1),
            taxName2: l.taxName2,
            taxRate2: String(l.taxRate2),
            taxAmount2: fmt2(l.taxAmount2),
            compoundedTax: l.compoundedTax,
            modernTimeEntriesJson: l.modernTimeEntries,
            expenseSourceId: l.expenseSourceId,
            itemSourceId: l.itemSourceId,
            taskSourceId: l.taskSourceId,
            updatedAt: nowFb,
            rawJson: rawLines[i],
          })
          .run();

        for (const teId of l.modernTimeEntries) {
          db.update(timeEntries)
            .set({ billed: true, invoiceSourceId: sourceId })
            .where(eq(timeEntries.sourceId, teId))
            .run();
        }
      }

      if (clientSourceId) {
        recomputeClientBalances(db, clientSourceId);
      }

      return getResource(db, "invoices", sourceId);
    }

    case "estimates": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, estimates);
      const numId = Number(sourceId) || 0;
      const clientSourceId = str(body.clientSourceId ?? body.customerid ?? body.clientid);
      const clientRow = clientSourceId
        ? db.select().from(clients).where(eq(clients.sourceId, clientSourceId)).get()
        : undefined;
      const currency = str(body.currencyCode ?? body.currency_code ?? clientRow?.currencyCode) ?? baseCurrency;
      const estimateNumber = str(body.estimateNumber ?? body.estimate_number) ?? nextEstimateNumber(db);
      const createDate = str(body.createDate ?? body.create_date) ?? today;

      const math = computeDocumentLinesAndTotals(body, body.amount);
      const uiStatus = str(body.uiStatus ?? body.ui_status ?? body.status) ?? "draft";
      const displayStatus = uiStatus === "draft" ? "draft" : "sent";
      const statusInt =
        uiStatus === "invoiced"
          ? 6
          : uiStatus === "accepted"
            ? 5
            : uiStatus === "declined"
              ? 4
              : uiStatus === "viewed"
                ? 3
                : uiStatus === "sent"
                  ? 2
                  : 1;

      const rawLines = math.lines.map((l) => ({
        lineid: l.position,
        estimateid: numId,
        type: Number(l.lineType) || 0,
        name: l.name ?? "",
        description: l.description ?? "",
        qty: String(l.qty),
        unit_cost: moneyObj(l.unitCost, currency),
        amount: moneyObj(l.lineSubtotal, currency),
        taxName1: l.taxName1,
        taxAmount1: String(l.taxRate1),
        taxName2: l.taxName2,
        taxAmount2: String(l.taxRate2),
        compounded_tax: l.compoundedTax,
        taskid: l.taskSourceId ? Number(l.taskSourceId) || null : null,
      }));

      const presentation = isRecord(body.presentation ?? body.presentationJson)
        ? (body.presentation ?? body.presentationJson)
        : {
            estimateid: numId,
            theme_primary_color: defaultThemeColor(db),
            theme_font_name: "modern",
            theme_layout: "simple",
            ...businessDateFormat(db),
          };

      const description =
        str(body.description) ?? math.lines[0]?.description ?? math.lines[0]?.name ?? "";

      const auditLogs = [
        {
          id: 1,
          logid: 1,
          estimateid: numId,
          event: "Created",
          status: statusInt,
          display_status: displayStatus,
          accepted: uiStatus === "accepted",
          invoiced: uiStatus === "invoiced",
          currency_code: currency,
          amount: moneyObj(math.totalAmount, currency),
          created_at: nowFb,
          ...auditStamp(actor, nowIso),
        },
      ];

      const rawJson = {
        id: numId,
        estimateid: numId,
        estimate_number: estimateNumber,
        accounting_systemid: accountingSystemId,
        customerid: clientSourceId ? Number(clientSourceId) || 0 : 0,
        ownerid: 1,
        sentid: statusInt > 1 ? 1 : 0,
        status: statusInt,
        display_status: displayStatus,
        ui_status: uiStatus,
        accepted: uiStatus === "accepted",
        invoiced: uiStatus === "invoiced",
        rich_proposal: Boolean(body.isProposal ?? body.rich_proposal),
        create_date: createDate,
        created_at: nowFb,
        updated: nowFb,
        currency_code: currency,
        language: "en",
        amount: moneyObj(math.totalAmount, currency),
        discount_total: moneyObj(math.discountAmount > 0 ? -math.discountAmount : 0, currency),
        discount_value: String(math.discountRate),
        po_number: str(body.poNumber ?? body.po_number),
        description,
        notes: str(body.notes) ?? "",
        terms: str(body.terms) ?? "",
        organization: str(body.organization) ?? clientRow?.organization ?? "",
        fname: str(body.firstName ?? body.fname) ?? clientRow?.firstName ?? "",
        lname: str(body.lastName ?? body.lname) ?? clientRow?.lastName ?? "",
        street: str(body.street) ?? clientRow?.pStreet ?? "",
        city: str(body.city) ?? clientRow?.pCity ?? "",
        province: str(body.province) ?? clientRow?.pProvince ?? "",
        code: str(body.code) ?? clientRow?.pCode ?? "",
        country: str(body.country) ?? clientRow?.pCountry ?? "",
        ext_archive: 0,
        vis_state: 0,
        lines: rawLines,
        presentation,
        invoices: [],
        audit_logs: auditLogs,
      };

      db.insert(estimates)
        .values({
          sourceId,
          clientSourceId,
          estimateNumber,
          status: uiStatus,
          uiStatus,
          displayStatus,
          v3Status: uiStatus,
          description: str(description),
          notes: str(body.notes),
          terms: str(body.terms),
          poNumber: str(body.poNumber ?? body.po_number),
          discountValue: String(math.discountRate),
          discountTotal: fmt2(math.discountAmount > 0 ? -math.discountAmount : 0),
          accepted: uiStatus === "accepted",
          invoiced: uiStatus === "invoiced",
          invoiceIdsJson: [],
          isProposal: Boolean(body.isProposal ?? body.rich_proposal),
          proposalSectionsJson: body.proposalSectionsJson ?? null,
          currencyCode: currency,
          amount: fmt2(math.totalAmount),
          createDate,
          organization: str(body.organization) ?? clientRow?.organization ?? null,
          firstName: str(body.firstName ?? body.fname) ?? clientRow?.firstName ?? null,
          lastName: str(body.lastName ?? body.lname) ?? clientRow?.lastName ?? null,
          street: str(body.street) ?? clientRow?.pStreet ?? null,
          city: str(body.city) ?? clientRow?.pCity ?? null,
          province: str(body.province) ?? clientRow?.pProvince ?? null,
          code: str(body.code) ?? clientRow?.pCode ?? null,
          country: str(body.country) ?? clientRow?.pCountry ?? null,
          presentationJson: presentation,
          contactsJson: [],
          auditLogsJson: auditLogs,
          updatedAt: nowFb,
          visibilityState: 0,
          rawJson,
        })
        .run();

      for (let i = 0; i < math.lines.length; i++) {
        const l = math.lines[i];
        db.insert(estimateLines)
          .values({
            estimateSourceId: sourceId,
            sourceId: String(l.position),
            position: l.position,
            lineType: l.lineType,
            name: l.name,
            description: l.description,
            quantity: String(l.qty),
            unitCostAmount: fmt2(l.unitCost),
            unitCostCurrencyCode: currency,
            amount: fmt2(l.lineSubtotal),
            currencyCode: currency,
            taxName1: l.taxName1,
            taxRate1: String(l.taxRate1),
            taxAmount1: fmt2(l.taxAmount1),
            taxName2: l.taxName2,
            taxRate2: String(l.taxRate2),
            taxAmount2: fmt2(l.taxAmount2),
            compoundedTax: l.compoundedTax,
            itemSourceId: l.itemSourceId,
            taskSourceId: l.taskSourceId,
            rawJson: rawLines[i],
          })
          .run();
      }

      return getResource(db, "estimates", sourceId);
    }

    case "payments": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, payments);
      const numId = Number(sourceId) || 0;
      const invoiceSourceId = str(body.invoiceSourceId ?? body.invoiceid);
      const invRow = invoiceSourceId
        ? db.select().from(invoices).where(eq(invoices.sourceId, invoiceSourceId)).get()
        : undefined;
      const clientSourceId = str(body.clientSourceId ?? body.clientid ?? invRow?.clientSourceId);
      const creditNoteSourceId = str(body.creditNoteSourceId ?? body.creditid);
      const fromCredit = Boolean(body.fromCredit ?? body.from_credit ?? creditNoteSourceId);
      const payType = str(body.type) ?? (fromCredit ? "Credit" : "Check");
      const currency = str(body.currencyCode ?? body.currency_code ?? (isRecord(body.amount) ? body.amount.code : null) ?? invRow?.currencyCode) ?? baseCurrency;
      const amountVal = round2(num(body.amount));
      const dateVal = str(body.date) ?? today;
      if (!(amountVal > 0)) throw httpError(400, "Payment amount must be greater than 0");
      if (invoiceSourceId && !invRow) throw httpError(404, "Invoice not found");
      if (invRow) assertPaymentCurrency(invRow.currencyCode || baseCurrency, currency);
      const invOutstanding = invRow ? round2(num(formatInvoiceRow(invRow, [], undefined, baseCurrency).outstanding)) : null;
      if (creditNoteSourceId) {
        const cn = db.select().from(creditNotes).where(eq(creditNotes.sourceId, creditNoteSourceId)).get();
        if (!cn || (cn.visibilityState ?? 0) === 1) throw httpError(404, "Credit note not found");
        const remaining = round2(num(cn.remainingAmount ?? cn.amount));
        if (amountVal > remaining) throw httpError(400, `The credit only has ${fmt2(remaining)} remaining`);
        const cnCurrency = (cn.currencyCode || baseCurrency).toUpperCase();
        if (cnCurrency !== currency.toUpperCase()) throw httpError(400, `The credit is in ${cnCurrency}, not ${currency.toUpperCase()}`);
        if (invOutstanding !== null && amountVal > invOutstanding) {
          throw httpError(400, `The invoice only has ${fmt2(invOutstanding)} outstanding`);
        }
      }
      // Overpayments of an invoice are recorded (a card may settle more than is due) but flagged.
      const overpaidBy = invOutstanding !== null && amountVal > invOutstanding ? round2(amountVal - invOutstanding) : 0;

      const rawJson = {
        id: numId,
        logid: numId,
        ...(overpaidBy > 0 ? { overpaid_amount: fmt2(overpaidBy) } : {}),
        accounting_systemid: accountingSystemId,
        invoiceid: invoiceSourceId ? Number(invoiceSourceId) || invoiceSourceId : null,
        clientid: clientSourceId ? Number(clientSourceId) || clientSourceId : 0,
        creditid: creditNoteSourceId ? Number(creditNoteSourceId) || creditNoteSourceId : null,
        amount: moneyObj(amountVal, currency),
        date: dateVal,
        type: payType,
        gateway: str(body.gateway),
        note: str(body.note ?? body.notes) ?? "",
        from_credit: fromCredit,
        send_client_notification: Boolean(body.sendClientNotification ?? body.send_client_notification ?? false),
        updated: nowFb,
        vis_state: 0,
      };

      db.insert(payments)
        .values({
          sourceId,
          invoiceSourceId,
          clientSourceId,
          type: payType,
          gateway: str(body.gateway),
          note: str(body.note ?? body.notes),
          creditNoteSourceId,
          fromCredit,
          currencyCode: currency,
          amount: fmt2(amountVal),
          date: dateVal,
          updatedAt: nowFb,
          visibilityState: 0,
          rawJson,
        })
        .run();

      if (creditNoteSourceId) {
        recomputeCreditNoteBalance(db, creditNoteSourceId);
      }
      if (invoiceSourceId) {
        recomputeInvoiceBalances(db, invoiceSourceId);
      } else if (clientSourceId) {
        recomputeClientBalances(db, clientSourceId);
      }

      return getResource(db, "payments", sourceId);
    }

    case "expenses": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, expenses);
      const numId = Number(sourceId) || 0;
      const categorySourceId = str(body.categorySourceId ?? body.categoryid);
      const catRow = categorySourceId
        ? db.select().from(expenseCategories).where(eq(expenseCategories.sourceId, categorySourceId)).get()
        : undefined;
      const currency = str(body.currencyCode ?? body.currency_code ?? (isRecord(body.amount) ? body.amount.code : null)) ?? baseCurrency;
      const enteredAmount = round2(num(body.amount));
      const dateVal = str(body.date) ?? today;
      const billable = Boolean(body.billable ?? false);
      const vendor = str(body.vendor);
      const notes = str(body.notes ?? body.description) ?? "";

      // Tax entry mode: by default the entered amount already includes tax (the total
      // paid) and tax is backed out of it. Send taxInclusive: false (or set the business
      // setting expenseAmountsIncludeTax to false) to enter pre-tax amounts; the stored
      // amount is then the pre-tax amount plus tax.
      const taxPercent1 = str(body.taxPercent1 ?? body.taxRate1);
      const taxPercent2 = str(body.taxPercent2 ?? body.taxRate2);
      const taxInclusive =
        body.taxInclusive !== undefined ? body.taxInclusive !== false : expenseAmountsIncludeTax(db);
      const computeTax = (pct: string | null) => {
        if (!pct) return 0;
        const rate = num(pct);
        const baseMinor = toMinor(enteredAmount);
        return fromMinor(Math.round(taxInclusive ? (baseMinor * rate) / (100 + rate) : (baseMinor * rate) / 100));
      };
      const taxName1 = str(body.taxName1);
      const taxAmt1 = body.taxAmount1 !== undefined && body.taxAmount1 !== null ? round2(num(body.taxAmount1)) : computeTax(taxPercent1);
      const taxName2 = str(body.taxName2);
      const taxAmt2 = body.taxAmount2 !== undefined && body.taxAmount2 !== null ? round2(num(body.taxAmount2)) : computeTax(taxPercent2);
      const amountVal = taxInclusive ? enteredAmount : fromMinor(toMinor(enteredAmount) + toMinor(taxAmt1) + toMinor(taxAmt2));

      const rawJson = {
        id: numId,
        expenseid: numId,
        accounting_systemid: accountingSystemId,
        categoryid: Number(categorySourceId) || categorySourceId,
        staffid: 1,
        clientid: body.clientSourceId ? Number(body.clientSourceId) || 0 : 0,
        projectid: body.projectSourceId ? Number(body.projectSourceId) || 0 : 0,
        vendor,
        date: dateVal,
        amount: moneyObj(amountVal, currency),
        notes,
        status: billable ? 1 : 0,
        billable,
        is_cogs: Boolean(catRow?.isCogs),
        isduplicate: false,
        from_bulk_import: false,
        has_receipt: Boolean(body.hasReceipt ?? body.has_receipt ?? false),
        include_receipt: false,
        markup_percent: str(body.markupPercent ?? body.markup_percent) ?? "0",
        compounded_tax: Boolean(body.compoundedTax ?? body.compounded_tax ?? false),
        taxName1,
        taxPercent1,
        taxAmount1: taxAmt1 > 0 ? moneyObj(taxAmt1, currency) : null,
        taxName2,
        taxPercent2,
        taxAmount2: taxAmt2 > 0 ? moneyObj(taxAmt2, currency) : null,
        updated: nowFb,
        version: `${nowFb}.000000`,
        vis_state: 0,
        category: catRow?.rawJson ?? null,
      };

      db.insert(expenses)
        .values({
          sourceId,
          accountingSystemId: accountingSystemId,
          categorySourceId,
          clientSourceId: str(body.clientSourceId ?? body.clientid),
          projectSourceId: str(body.projectSourceId ?? body.projectid),
          invoiceSourceId: str(body.invoiceSourceId ?? body.invoiceid),
          staffSourceId: "1",
          vendor,
          notes,
          currencyCode: currency,
          amount: fmt2(amountVal),
          date: dateVal,
          bankName: str(body.bankName ?? body.bank_name),
          accountName: str(body.accountName ?? body.account_name),
          status: billable ? 1 : 0,
          markupPercent: str(body.markupPercent ?? body.markup_percent) ?? "0",
          compoundedTax: Boolean(body.compoundedTax ?? body.compounded_tax ?? false),
          billable,
          hasReceipt: Boolean(body.hasReceipt ?? body.has_receipt ?? false),
          isCogs: Boolean(catRow?.isCogs),
          isDuplicate: Boolean(body.isDuplicate ?? body.isduplicate ?? false),
          updatedAt: nowFb,
          visibilityState: 0,
          rawJson,
        })
        .run();

      if (taxName1 || taxAmt1 > 0) {
        db.insert(expenseTaxes)
          .values({
            expenseSourceId: sourceId,
            slot: 1,
            taxName: taxName1 ?? "Tax 1",
            taxPercent: taxPercent1 ?? "0",
            taxAmount: fmt2(taxAmt1),
            currencyCode: currency,
          })
          .run();
      }
      if (taxName2 || taxAmt2 > 0) {
        db.insert(expenseTaxes)
          .values({
            expenseSourceId: sourceId,
            slot: 2,
            taxName: taxName2 ?? "Tax 2",
            taxPercent: taxPercent2 ?? "0",
            taxAmount: fmt2(taxAmt2),
            currencyCode: currency,
          })
          .run();
      }

      return getResource(db, "expenses", sourceId);
    }

    case "expenseCategories": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, expenseCategories);
      const numId = Number(sourceId) || 0;
      const category = str(body.category ?? body.name ?? body.title) ?? "Custom Category";
      const rawJson = {
        id: numId,
        categoryid: numId,
        category,
        parentid: body.parentSourceId ? Number(body.parentSourceId) : null,
        is_cogs: Boolean(body.isCogs ?? body.is_cogs ?? false),
        is_editable: true,
        transaction_posted: false,
        created_at: nowFb,
        updated_at: nowFb,
        vis_state: 0,
      };
      db.insert(expenseCategories)
        .values({
          sourceId,
          category,
          parentSourceId: str(body.parentSourceId ?? body.parentid),
          createdAt: nowFb,
          updatedAt: nowFb,
          isCogs: Boolean(body.isCogs ?? body.is_cogs ?? false),
          isEditable: true,
          transactionPosted: false,
          visibilityState: 0,
          rawJson,
        })
        .run();
      return getResource(db, "expenseCategories", sourceId);
    }

    case "items": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, items);
      const numId = Number(sourceId) || 0;
      const name = str(body.name ?? body.title) ?? "Item";
      const description = str(body.description) ?? "";
      const qty = str(body.quantity ?? body.qty) ?? "1";
      const unitCostAmt = fmt2(body.unitCostAmount ?? body.unit_cost ?? body.unitCost ?? body.amount ?? body.rate ?? 0);
      const currency = str(body.unitCostCurrencyCode ?? body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const tax1 = str(body.tax1SourceId ?? body.tax1) ?? "0";
      const tax2 = str(body.tax2SourceId ?? body.tax2) ?? "0";
      const rawJson = {
        id: numId,
        itemid: numId,
        accounting_systemid: accountingSystemId,
        name,
        description,
        qty,
        unit_cost: moneyObj(unitCostAmt, currency),
        inventory: str(body.inventory),
        sku: str(body.sku),
        tax1: Number(tax1) || 0,
        tax2: Number(tax2) || 0,
        updated: nowFb,
        vis_state: 0,
      };
      db.insert(items)
        .values({
          sourceId,
          name,
          description,
          sku: str(body.sku),
          inventory: str(body.inventory),
          quantity: qty,
          unitCostAmount: unitCostAmt,
          unitCostCurrencyCode: currency,
          tax1SourceId: tax1,
          tax2SourceId: tax2,
          updatedAt: nowFb,
          visibilityState: 0,
          rawJson,
        })
        .run();
      return getResource(db, "items", sourceId);
    }

    case "taxes": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, taxes);
      const numId = Number(sourceId) || 0;
      const name = str(body.name ?? body.title) ?? "Tax";
      const amount = str(body.amount ?? body.rate ?? "0") ?? "0";
      const number = str(body.number ?? body.taxNumber);
      const compound = Boolean(body.compound ?? false);
      const rawJson = {
        id: numId,
        taxid: numId,
        accounting_systemid: accountingSystemId,
        name,
        amount,
        number,
        compound,
        updated: nowFb,
      };
      db.insert(taxes)
        .values({
          sourceId,
          accountingSystemId: accountingSystemId,
          name,
          number,
          amount,
          compound,
          updatedAt: nowFb,
          rawJson,
        })
        .run();
      return getResource(db, "taxes", sourceId);
    }

    case "projects": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, projects);
      const numId = Number(sourceId) || 0;
      const title = str(body.title ?? body.name) ?? "New Project";
      const internal = Boolean(body.internal ?? false);
      const clientSourceId = internal ? null : str(body.clientSourceId ?? body.client_id ?? body.clientid);
      const projectType = str(body.projectType ?? body.project_type) ?? "fixed_price";
      const billingMethod = str(body.billingMethod ?? body.billing_method) ?? "project_rate";
      const fixedPriceAmount = body.fixedPriceAmount !== undefined || body.fixed_price !== undefined
        ? fmt2(body.fixedPriceAmount ?? body.fixed_price)
        : null;
      const rateAmount = body.rateAmount !== undefined || body.rate !== undefined
        ? fmt2(body.rateAmount ?? body.rate)
        : null;
      const rawJson = {
        id: numId,
        title,
        description: str(body.description) ?? "",
        due_date: str(body.dueDate ?? body.due_date),
        client_id: clientSourceId ? Number(clientSourceId) || clientSourceId : null,
        internal,
        budget: body.budget ? Number(body.budget) : null,
        fixed_price: fixedPriceAmount,
        rate: rateAmount,
        billing_method: billingMethod,
        project_type: projectType,
        active: true,
        complete: false,
        created_at: nowIso.slice(0, 19),
        updated_at: nowIso.slice(0, 19),
        logged_duration: 0,
        services: [],
        billed_amount: "0.00",
        billed_status: "unbilled",
      };
      db.insert(projects)
        .values({
          sourceId,
          businessSourceId,
          clientSourceId,
          title,
          description: str(body.description),
          projectType,
          billingMethod,
          fixedPriceAmount,
          rateAmount,
          flatRate: fixedPriceAmount,
          budget: str(body.budget),
          dueDate: str(body.dueDate ?? body.due_date),
          internal,
          billedAmount: "0.00",
          billedStatus: "unbilled",
          complete: false,
          active: true,
          loggedDuration: 0,
          servicesJson: [],
          createdAt: nowIso.slice(0, 19),
          updatedAt: nowIso.slice(0, 19),
          rawJson,
        })
        .run();
      return getResource(db, "projects", sourceId);
    }

    case "services": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, services);
      const numId = Number(sourceId) || 0;
      const name = str(body.name ?? body.title) ?? "Service";
      const billable = Boolean(body.billable ?? true);
      const rateVal = fmt2(body.rate ?? body.amount ?? 0);
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const rawJson = {
        id: numId,
        business_id: businessSourceId,
        name,
        description: str(body.description) ?? "",
        tax1: str(body.tax1 ?? body.taxSourceId ?? body.tax_id),
        billable,
        project_default: false,
        vis_state: 0,
      };
      db.insert(services)
        .values({
          sourceId,
          businessSourceId,
          name,
          billable,
          visibilityState: 0,
          rawJson,
        })
        .run();
      db.insert(serviceRates)
        .values({
          serviceSourceId: sourceId,
          amount: rateVal,
          currencyCode: currency,
          rawJson: { service_rate: { rate: rateVal, service_id: numId, business_id: businessSourceId } },
        })
        .run();
      return getResource(db, "services", sourceId);
    }

    case "serviceRates": {
      const serviceSourceId = str(body.serviceSourceId ?? body.service_id ?? body.sourceId) ?? "1";
      const rateVal = fmt2(body.rate ?? body.amount ?? 0);
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      db.delete(serviceRates).where(eq(serviceRates.serviceSourceId, serviceSourceId)).run();
      db.insert(serviceRates)
        .values({
          serviceSourceId,
          amount: rateVal,
          currencyCode: currency,
          rawJson: { service_rate: { rate: rateVal, service_id: Number(serviceSourceId) || serviceSourceId, business_id: businessSourceId } },
        })
        .run();
      return getResource(db, "serviceRates", serviceSourceId);
    }

    case "tasks": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, tasks);
      const numId = Number(sourceId) || 0;
      const name = str(body.name ?? body.tname ?? body.title) ?? "Task";
      const description = str(body.description ?? body.tdesc) ?? "";
      const billable = Boolean(body.billable ?? true);
      const rateVal = fmt2(body.rateAmount ?? body.rate ?? body.amount ?? 0);
      const currency = str(body.currencyCode) ?? baseCurrency;
      const rawJson = {
        id: numId,
        taskid: numId,
        name,
        tname: name,
        description,
        tdesc: description,
        billable,
        project_default: false,
        rate: moneyObj(rateVal, currency),
        tax1: 0,
        tax2: 0,
        updated: nowFb,
        vis_state: 0,
      };
      db.insert(tasks)
        .values({
          sourceId,
          name,
          description,
          billable,
          rateAmount: rateVal,
          visibilityState: 0,
          rawJson,
        })
        .run();
      return getResource(db, "tasks", sourceId);
    }

    case "timeEntries": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, timeEntries);
      const numId = Number(sourceId) || 0;
      const clientSourceId = str(body.clientSourceId ?? body.client_id);
      const projectSourceId = str(body.projectSourceId ?? body.project_id);
      const serviceSourceId = str(body.serviceSourceId ?? body.service_id);
      const taskSourceId = str(body.taskSourceId ?? body.task_id);
      const duration = Math.round(num(body.duration ?? (body.hours ? num(body.hours) * 3600 : 0)));
      const isLogged = body.isLogged !== undefined ? Boolean(body.isLogged) : body.is_logged !== undefined ? Boolean(body.is_logged) : true;
      const activeTimer = Boolean(body.activeTimer ?? body.active_timer ?? !isLogged);
      const startedAt = str(body.startedAt ?? body.started_at ?? body.date) ?? nowIso;
      const billable = Boolean(body.billable ?? true);
      const billed = Boolean(body.billed ?? false);
      const note = str(body.note ?? body.notes ?? body.description) ?? "";

      const identitySourceId = str(body.identitySourceId ?? body.identity_id) ?? actor?.userSourceId ?? null;
      const rawJson = {
        id: numId,
        identity_id: identitySourceId,
        is_logged: isLogged,
        started_at: startedAt,
        created_at: nowIso,
        local_started_at: startedAt.replace(/Z$/, ""),
        local_timezone: biz.timezone,
        client_id: clientSourceId ? Number(clientSourceId) || clientSourceId : null,
        project_id: projectSourceId ? Number(projectSourceId) || projectSourceId : null,
        task_id: taskSourceId ? Number(taskSourceId) || taskSourceId : null,
        service_id: serviceSourceId ? Number(serviceSourceId) || serviceSourceId : null,
        note,
        active: true,
        billable,
        billed,
        internal: false,
        duration,
        timer: !isLogged ? { id: numId, is_running: true } : null,
      };

      db.insert(timeEntries)
        .values({
          sourceId,
          businessSourceId,
          identitySourceId,
          clientSourceId,
          projectSourceId,
          serviceSourceId,
          taskSourceId,
          invoiceSourceId: str(body.invoiceSourceId ?? body.invoice_id),
          startedAt,
          localStartedAt: startedAt.replace(/Z$/, ""),
          createdAt: nowIso,
          duration,
          note,
          billable,
          billed,
          isLogged,
          activeTimer,
          rawJson,
        })
        .run();

      if (projectSourceId) {
        recomputeProjectTotals(db, projectSourceId);
      }

      return getResource(db, "timeEntries", sourceId);
    }

    case "bills": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, bills);
      const vendorSourceId = str(body.vendorSourceId ?? body.vendorid ?? body.vendor_id);
      const billNumber = str(body.billNumber ?? body.bill_number ?? body.number) ?? `BILL-${sourceId}`;
      const issueDate = str(body.issueDate ?? body.issue_date ?? body.date) ?? today;
      const dueDate = str(body.dueDate ?? body.due_date) ?? issueDate;
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const amountVal = fmt2(body.amount ?? 0);
      const rawJson = {
        id: Number(sourceId) || sourceId,
        vendorid: vendorSourceId,
        bill_number: billNumber,
        issue_date: issueDate,
        due_date: dueDate,
        amount: moneyObj(amountVal, currency),
        paid: moneyObj(0, currency),
        outstanding: moneyObj(amountVal, currency),
        currency_code: currency,
        status: str(body.status) ?? "unpaid",
        notes: str(body.notes),
        vis_state: 0,
      };
      db.insert(bills)
        .values({
          sourceId,
          vendorSourceId,
          billNumber,
          issueDate,
          dueDate,
          amount: amountVal,
          paidAmount: "0.00",
          outstandingAmount: amountVal,
          currencyCode: currency,
          status: str(body.status) ?? "unpaid",
          notes: str(body.notes),
          visibilityState: 0,
          rawJson,
        })
        .run();
      return getResource(db, "bills", sourceId);
    }

    case "billPayments": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, billPayments);
      const billSourceId = str(body.billSourceId ?? body.billid ?? body.bill_id);
      const vendorSourceId = str(body.vendorSourceId ?? body.vendorid ?? body.vendor_id);
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const amountVal = fmt2(body.amount ?? 0);
      const dateVal = str(body.date) ?? today;
      const type = str(body.type) ?? "Bank Transfer";
      const rawJson = {
        id: Number(sourceId) || sourceId,
        billid: billSourceId,
        vendorid: vendorSourceId,
        amount: moneyObj(amountVal, currency),
        date: dateVal,
        type,
        note: str(body.note ?? body.notes),
        vis_state: 0,
      };
      db.insert(billPayments)
        .values({
          sourceId,
          billSourceId,
          vendorSourceId,
          amount: amountVal,
          currencyCode: currency,
          date: dateVal,
          type,
          note: str(body.note ?? body.notes),
          visibilityState: 0,
          rawJson,
        })
        .run();

      if (billSourceId) {
        const bill = db.select().from(bills).where(eq(bills.sourceId, billSourceId)).get();
        if (bill) {
          const allBp = db
            .select()
            .from(billPayments)
            .where(and(eq(billPayments.billSourceId, billSourceId), sql`${billPayments.visibilityState} IS NOT 1`))
            .all();
          const paid = round2(allBp.reduce((s, p) => s + num(p.amount), 0));
          const out = round2(Math.max(0, num(bill.amount) - paid));
          db.update(bills)
            .set({
              paidAmount: fmt2(paid),
              outstandingAmount: fmt2(out),
              status: out <= 0 ? "paid" : "partial",
            })
            .where(eq(bills.sourceId, billSourceId))
            .run();
        }
      }
      return getResource(db, "billPayments", sourceId);
    }

    case "billVendors": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, billVendors);
      const name = str(body.name ?? body.vendor_name ?? body.organization ?? body.title) ?? "Vendor";
      const email = str(body.email ?? body.primary_contact_email);
      const phone = str(body.phone);
      const rawJson = {
        id: Number(sourceId) || sourceId,
        vendorid: Number(sourceId) || sourceId,
        vendor_name: name,
        name,
        primary_contact_email: email,
        phone,
        vis_state: 0,
      };
      db.insert(billVendors)
        .values({
          sourceId,
          name,
          email,
          phone,
          visibilityState: 0,
          rawJson,
        })
        .run();
      return getResource(db, "billVendors", sourceId);
    }

    case "creditNotes": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, creditNotes);
      const numId = Number(sourceId) || 0;
      const clientSourceId = str(body.clientSourceId ?? body.clientid ?? body.customerid);
      const creditNumber = str(body.creditNumber ?? body.credit_number) ?? nextCreditNumber(db);
      const creditType = str(body.creditType ?? body.credit_type) ?? "goodwill";
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const math = computeDocumentLinesAndTotals(body, body.amount);
      const amountVal = fmt2(math.totalAmount);
      const dateVal = str(body.date ?? body.create_date ?? body.createDate) ?? today;
      const description = str(body.description ?? body.notes) ?? "Credit Note";

      const rawJson = {
        id: numId,
        creditid: numId,
        credit_number: creditNumber,
        accounting_systemid: accountingSystemId,
        clientid: clientSourceId ? Number(clientSourceId) || clientSourceId : 0,
        create_date: dateVal,
        credit_type: creditType,
        currency_code: currency,
        amount: moneyObj(amountVal, currency),
        paid: moneyObj(amountVal, currency),
        status: "created",
        display_status: "created",
        payment_status: "unpaid",
        description,
        notes: str(body.notes) ?? "",
        terms: str(body.terms),
        ext_archive: 0,
        vis_state: 0,
      };

      db.insert(creditNotes)
        .values({
          sourceId,
          clientSourceId,
          creditNumber,
          creditType,
          description,
          notes: str(body.notes),
          terms: str(body.terms),
          amount: amountVal,
          paidAmount: "0.00",
          remainingAmount: amountVal,
          currencyCode: currency,
          date: dateVal,
          status: "created",
          displayStatus: "created",
          v3Status: "created",
          extArchive: 0,
          linesJson: math.lines,
          visibilityState: 0,
          rawJson,
        })
        .run();

      for (const l of math.lines) {
        db.insert(creditNoteLines)
          .values({
            creditNoteSourceId: sourceId,
            sourceId: String(l.position),
            name: l.name ?? "Credit",
            description: l.description,
            quantity: String(l.qty),
            unitCostAmount: fmt2(l.unitCost),
            amount: fmt2(l.lineSubtotal),
            currencyCode: currency,
            taxName1: l.taxName1,
            taxAmount1: fmt2(l.taxAmount1),
            taxName2: l.taxName2,
            taxAmount2: fmt2(l.taxAmount2),
            rawJson: l,
          })
          .run();
      }

      if (clientSourceId) {
        recomputeClientBalances(db, clientSourceId);
      }

      return getResource(db, "creditNotes", sourceId);
    }

    case "otherIncome":
    case "otherIncomes": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, otherIncomes);
      const categoryName = str(body.categoryName ?? body.category_name ?? body.category) ?? "Online Sales";
      const paymentType = str(body.paymentType ?? body.payment_type ?? body.type) ?? "Bank Transfer";
      const sourceName = str(body.sourceName ?? body.source ?? body.title) ?? "Other Income";
      const dateVal = str(body.date) ?? today;
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const amountVal = fmt2(body.amount ?? 0);
      const note = str(body.note ?? body.notes) ?? "";
      const rawJson = {
        id: Number(sourceId) || sourceId,
        incomeid: Number(sourceId) || sourceId,
        category_name: categoryName,
        payment_type: paymentType,
        source: sourceName,
        date: dateVal,
        amount: moneyObj(amountVal, currency),
        note,
        taxes: Array.isArray(body.taxes) ? body.taxes : [],
        vis_state: 0,
        updated: nowFb,
      };
      db.insert(otherIncomes)
        .values({
          sourceId,
          categoryName,
          paymentType,
          sourceName,
          date: dateVal,
          amount: amountVal,
          currencyCode: currency,
          note,
          taxesJson: Array.isArray(body.taxes) ? body.taxes : [],
          visibilityState: 0,
          updatedAt: nowFb,
          rawJson,
        })
        .run();
      return getResource(db, "otherIncomes", sourceId);
    }

    case "checkoutLinks": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, checkoutLinks);
      const name = str(body.name ?? body.title) ?? "Checkout Link";
      const amountVal = fmt2(body.amount ?? 0);
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      // Default slugs carry 16+ random characters so they cannot be guessed (public lookups
      // ignore custom slugs shorter than 16 characters and use the share token instead).
      const slug =
        str(body.urlSlug ?? body.url_slug) ??
        [name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40), randomSlugSuffix()]
          .filter(Boolean)
          .join("-");
      const rawJson = {
        id: sourceId,
        name,
        description: str(body.description),
        amount: moneyObj(amountVal, currency),
        currency_code: currency,
        active: Boolean(body.active ?? true),
        url_slug: slug,
        created_at: nowIso,
        vis_state: 0,
      };
      db.insert(checkoutLinks)
        .values({
          sourceId,
          name,
          description: str(body.description),
          amount: amountVal,
          currencyCode: currency,
          taxSourceId: str(body.taxSourceId),
          active: Boolean(body.active ?? true),
          urlSlug: slug,
          paymentsCount: 0,
          totalCollected: "0.00",
          createdAt: nowIso,
          visibilityState: 0,
          rawJson,
        })
        .run();
      return getResource(db, "checkoutLinks", sourceId);
    }

    case "invoiceProfiles":
    case "recurringProfiles": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, recurringProfiles);
      const clientSourceId = str(body.clientSourceId ?? body.customerid ?? body.clientid);
      const profileNumber = str(body.profileNumber ?? body.profile_number) ?? String(sourceId).padStart(7, "0");
      const frequency = str(body.frequency) ?? "m";
      const createDate = str(body.createDate ?? body.create_date) ?? today;
      const nextDate = str(body.nextDate ?? body.next_date) ?? createDate;
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const math = computeDocumentLinesAndTotals(body, body.amount);
      const rawJson = {
        id: Number(sourceId) || sourceId,
        profileid: Number(sourceId) || sourceId,
        customerid: clientSourceId,
        create_date: createDate,
        frequency,
        amount: moneyObj(math.totalAmount, currency),
        currency_code: currency,
        description: str(body.description),
        notes: str(body.notes),
        terms: str(body.terms),
        lines: math.lines,
        vis_state: 0,
      };
      db.insert(recurringProfiles)
        .values({
          sourceId,
          clientSourceId,
          profileNumber,
          status: str(body.status) ?? "active",
          createDate,
          nextDate,
          frequency,
          occurrences: Number(body.occurrences ?? 0),
          totalOccurrences: Number(body.totalOccurrences ?? 0),
          sendEmail: Boolean(body.sendEmail ?? true),
          includePdf: Boolean(body.includePdf ?? true),
          autoBill: Boolean(body.autoBill ?? false),
          description: str(body.description),
          notes: str(body.notes),
          terms: str(body.terms),
          poNumber: str(body.poNumber),
          discountValue: String(math.discountRate),
          discountTotal: fmt2(math.discountAmount),
          amount: fmt2(math.totalAmount),
          currencyCode: currency,
          presentationJson: body.presentation ?? null,
          linesJson: math.lines,
          visibilityState: 0,
          updatedAt: nowFb,
          rawJson,
        })
        .run();
      return getResource(db, "recurringProfiles", sourceId);
    }

    case "retainers": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, retainers);
      const clientSourceId = str(body.clientSourceId ?? body.clientid ?? body.customerid);
      const title = str(body.title ?? body.name ?? body.description) ?? "Monthly Retainer";
      const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
      const amountVal = fmt2(body.amount ?? body.rateAmount ?? 0);
      const startDate = str(body.startDate ?? body.start_date) ?? today;
      const nextIssueDate = str(body.nextIssueDate ?? body.next_issue_date) ?? startDate;
      const rawJson = {
        id: sourceId,
        client_source_id: clientSourceId,
        title,
        status: str(body.status) ?? "active",
        frequency: str(body.frequency) ?? "monthly",
        start_date: startDate,
        next_issue_date: nextIssueDate,
        amount: moneyObj(amountVal, currency),
        currency_code: currency,
        vis_state: 0,
      };
      db.insert(retainers)
        .values({
          sourceId,
          clientSourceId,
          title,
          status: str(body.status) ?? "active",
          frequency: str(body.frequency) ?? "monthly",
          startDate,
          nextIssueDate,
          hoursBudget: str(body.hoursBudget ?? body.hours_budget),
          rateAmount: str(body.rateAmount ?? body.rate_amount),
          amount: amountVal,
          currencyCode: currency,
          description: str(body.description),
          notes: str(body.notes),
          terms: str(body.terms),
          visibilityState: 0,
          updatedAt: nowFb,
          rawJson,
        })
        .run();
      return getResource(db, "retainers", sourceId);
    }

    case "journalEntryAccounts": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, journalEntryAccounts);
      const accountName = str(body.accountName ?? body.account_name ?? body.name ?? body.title);
      const accountNumber = str(body.accountNumber ?? body.account_number);
      const accountType = normalizeAccountType(str(body.accountType ?? body.account_type ?? body.type));
      if (!accountName) throw new Error("Account name is required");
      if (!accountNumber) throw new Error("Account number is required");
      if (!accountType) throw new Error("Account type must be one of asset, liability, equity, income or expense");
      const currency = str(body.currencyCode ?? body.currency_code) ?? loadReportBusinessInfo(db).baseCurrency;
      const rawJson = {
        id: Number(sourceId) || sourceId,
        accountid: Number(sourceId) || sourceId,
        account_name: accountName,
        account_number: accountNumber,
        account_type: accountType,
        balance: "0",
        created_at: nowFb,
        currency_code: currency,
        sub_accounts: [],
      };
      db.insert(journalEntryAccounts)
        .values({
          sourceId,
          accountNumber,
          name: accountName,
          accountName,
          accountType,
          balance: "0.00",
          currencyCode: currency,
          custom: true,
          createdAt: nowFb,
          subAccountsJson: [],
          rawJson,
        })
        .run();
      return getResource(db, "journalEntryAccounts", sourceId);
    }

    case "journalEntrySubAccounts": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, journalEntrySubAccounts);
      const parentAccountSourceId = str(body.parentAccountSourceId ?? body.parentid ?? body.accountSourceId);
      const parent = parentAccountSourceId
        ? db.select().from(journalEntryAccounts).where(eq(journalEntryAccounts.sourceId, parentAccountSourceId)).get()
        : undefined;
      if (!parent) throw new Error("Parent account not found");
      const name = str(body.name ?? body.account_sub_name ?? body.title);
      if (!name) throw new Error("Sub-account name is required");
      const siblingCount = db
        .select({ id: journalEntrySubAccounts.id })
        .from(journalEntrySubAccounts)
        .where(eq(journalEntrySubAccounts.parentAccountSourceId, parent.sourceId))
        .all().length;
      const subAccountNumber = str(body.subAccountNumber ?? body.account_sub_number) ?? String(siblingCount + 1);
      const accountType = normalizeAccountType(parent.accountType) ?? normalizeAccountType(str(body.accountType ?? body.account_type)) ?? "expense";
      const currency = str(body.currencyCode ?? body.currency_code) ?? parent.currencyCode ?? loadReportBusinessInfo(db).baseCurrency;
      const rawJson = {
        id: Number(sourceId) || sourceId,
        sub_accountid: Number(sourceId) || sourceId,
        parentid: parentAccountSourceId,
        account_sub_name: name,
        account_sub_number: subAccountNumber,
        account_type: accountType,
        balance: "0",
        created_at: nowFb,
        currency_code: currency,
        custom: true,
        transaction_posted: false,
      };
      db.insert(journalEntrySubAccounts)
        .values({
          sourceId,
          parentAccountSourceId,
          subAccountNumber,
          name,
          accountType,
          balance: "0.00",
          currencyCode: currency,
          custom: true,
          transactionPosted: false,
          createdAt: nowFb,
          rawJson,
        })
        .run();
      return getResource(db, "journalEntrySubAccounts", sourceId);
    }

    case "manualJournalEntries": {
      // IDs are always generated server-side; client-supplied IDs are ignored.
      const sourceId = nextNumericSourceId(db, manualJournalEntries);
      const name = str(body.name ?? body.title) ?? "Manual Journal Entry";
      const description = str(body.description ?? body.notes) ?? "";
      const userEnteredDate = str(body.userEnteredDate ?? body.user_entered_date ?? body.date);
      if (!userEnteredDate || !/^\d{4}-\d{2}-\d{2}$/.test(userEnteredDate)) {
        throw new Error("Journal entry date is required (YYYY-MM-DD)");
      }
      const currency = str(body.currencyCode ?? body.currency_code) ?? loadReportBusinessInfo(db).baseCurrency;
      const rawLines = Array.isArray(body.lines ?? body.linesJson ?? body.details ?? body.entries)
        ? ((body.lines ?? body.linesJson ?? body.details ?? body.entries) as Array<Record<string, unknown>>)
        : [];

      const parsedLines = rawLines.map((l) => ({
        accountSourceId: str(l.accountSourceId ?? l.account_source_id ?? l.accountid ?? l.accountId),
        subAccountSourceId: str(l.subAccountSourceId ?? l.sub_account_source_id ?? l.sub_accountid ?? l.subAccountId),
        debit: round2(num(l.debit ?? l.debitAmount ?? l.debit_amount ?? 0)),
        credit: round2(num(l.credit ?? l.creditAmount ?? l.credit_amount ?? 0)),
        description: str(l.description ?? l.note) ?? description,
      }));

      const knownAccounts = new Set(db.select({ id: journalEntryAccounts.sourceId }).from(journalEntryAccounts).all().map((a) => a.id));
      const knownSubs = new Map(
        db
          .select({ id: journalEntrySubAccounts.sourceId, parent: journalEntrySubAccounts.parentAccountSourceId })
          .from(journalEntrySubAccounts)
          .all()
          .map((a) => [a.id, a.parent]),
      );
      for (const [idx, l] of parsedLines.entries()) {
        if (!l.accountSourceId || !knownAccounts.has(l.accountSourceId)) {
          throw new Error(`Line ${idx + 1}: choose an account from the chart of accounts`);
        }
        if (l.subAccountSourceId && knownSubs.get(l.subAccountSourceId) !== l.accountSourceId) {
          throw new Error(`Line ${idx + 1}: sub-account does not belong to the selected account`);
        }
        if (l.debit < 0 || l.credit < 0 || (l.debit > 0 && l.credit > 0)) {
          throw new Error(`Line ${idx + 1}: enter either a debit or a credit (positive amounts)`);
        }
      }

      const totalDebit = round2(parsedLines.reduce((s, l) => s + l.debit, 0));
      const totalCredit = round2(parsedLines.reduce((s, l) => s + l.credit, 0));

      if (totalDebit <= 0 || Math.abs(totalDebit - totalCredit) >= 0.01) {
        throw new Error(
          `Manual journal entry must be balanced with debits == credits > 0 (got debit=${fmt2(totalDebit)}, credit=${fmt2(totalCredit)})`,
        );
      }

      const rawJson = {
        id: sourceId,
        name,
        description,
        user_entered_date: userEnteredDate,
        currency_code: currency,
        total_debit: fmt2(totalDebit),
        total_credit: fmt2(totalCredit),
        lines: parsedLines,
        created_at: nowFb,
        vis_state: 0,
      };

      db.insert(manualJournalEntries)
        .values({
          sourceId,
          name,
          description,
          userEnteredDate,
          currencyCode: currency,
          totalDebit: fmt2(totalDebit),
          totalCredit: fmt2(totalCredit),
          linesJson: parsedLines,
          createdAt: nowFb,
          visibilityState: 0,
          rawJson,
        })
        .run();

      const allAccts = db.select().from(journalEntryAccounts).all();
      const acctMap = new Map(allAccts.map((a) => [a.sourceId, a]));
      const allSubs = db.select().from(journalEntrySubAccounts).all();
      const subMap = new Map(allSubs.map((s) => [s.sourceId, s]));

      for (let i = 0; i < parsedLines.length; i++) {
        const line = parsedLines[i];
        const detailId = `${sourceId}-${i + 1}`;
        const acct = line.accountSourceId ? acctMap.get(line.accountSourceId) : undefined;
        const sub = line.subAccountSourceId ? subMap.get(line.subAccountSourceId) : undefined;
        const balVal = round2(line.debit - line.credit);
        const detailRaw = {
          id: detailId,
          detailid: detailId,
          name,
          description: line.description,
          detail_type: "manual",
          user_entered_date: userEnteredDate,
          debit: line.debit > 0 ? moneyObj(line.debit, currency) : null,
          credit: line.credit > 0 ? moneyObj(line.credit, currency) : null,
          balance: moneyObj(balVal, currency),
          currency_code: currency,
          account: acct
            ? {
                id: Number(acct.sourceId) || acct.sourceId,
                accountid: Number(acct.sourceId) || acct.sourceId,
                account_name: acct.accountName ?? acct.name,
                account_number: acct.accountNumber,
                account_type: acct.accountType,
                    }
            : null,
          sub_account: sub
            ? {
                id: Number(sub.sourceId) || sub.sourceId,
                sub_accountid: Number(sub.sourceId) || sub.sourceId,
                parentid: Number(sub.parentAccountSourceId) || sub.parentAccountSourceId,
                account_sub_name: sub.name,
                account_sub_number: sub.subAccountNumber,
                    }
            : null,
          entry: {
            id: sourceId,
            entryid: sourceId,
            },
        };

        db.insert(journalEntryDetails)
          .values({
            sourceId: detailId,
            detailId,
            entryId: sourceId,
            accountSourceId: acct?.sourceId ?? line.accountSourceId,
            accountName: acct?.accountName ?? acct?.name ?? "Account",
            accountNumber: acct?.accountNumber ?? null,
            accountType: acct?.accountType ?? null,
            subAccountSourceId: sub?.sourceId ?? line.subAccountSourceId,
            subAccountName: sub?.name ?? null,
            subAccountNumber: sub?.subAccountNumber ?? null,
            userEnteredDate,
            name,
            description: line.description,
            detailType: "manual",
            debitAmount: line.debit > 0 ? fmt2(line.debit) : null,
            creditAmount: line.credit > 0 ? fmt2(line.credit) : null,
            balance: fmt2(balVal),
            currencyCode: currency,
            entryJson: detailRaw.entry,
            rawJson: detailRaw,
          })
          .run();
      }

      return getResource(db, "manualJournalEntries", sourceId);
    }

    case "clientContacts": {
      const clientSourceId = str(body.clientSourceId ?? body.clientid ?? body.userid);
      if (!clientSourceId) throw new Error("clientSourceId is required");
      if (!db.select().from(clients).where(eq(clients.sourceId, clientSourceId)).get()) throw new Error("Client not found");
      const sourceId = `contact-${crypto.randomUUID()}`;
      const firstName = str(body.firstName ?? body.fname);
      const lastName = str(body.lastName ?? body.lname);
      const email = str(body.email);
      if (!firstName && !lastName && !email) throw new Error("A contact needs a name or an email");
      db.insert(clientContacts)
        .values({
          clientSourceId,
          sourceId,
          firstName,
          lastName,
          email,
          phone: str(body.phone ?? body.busPhone),
          mobilePhone: str(body.mobilePhone ?? body.mobPhone),
          isPrimary: Boolean(body.isPrimary),
          rawJson: { userid: sourceId, fname: firstName, lname: lastName, email },
        })
        .run();
      return getResource(db, "clientContacts", sourceId);
    }

    default:
      // Reject instead of silently writing an ad-hoc businessResources row that nothing reads.
      throw new Error(`Creating ${resource} through the resource API is not supported`);
  }
}

/** Transactional entry point: every statement of the write commits or rolls back together. */
export function updateTypedResource(db: DatabaseClient, resource: ResourceName, sourceId: string, rawBody: Body) {
  validateResourceBody(unwrapBody(rawBody));
  return inTransaction(db, () => updateTypedResourceImpl(db, resource, sourceId, rawBody));
}

function updateTypedResourceImpl(db: DatabaseClient, resource: ResourceName, sourceId: string, rawBody: Body) {
  const existing = getResource(db, resource, sourceId) as Record<string, unknown> | undefined;
  if (!existing) return null;

  const body = unwrapBody(rawBody);
  const nowFb = fbTimestamp();
  const nowIso = new Date().toISOString();
  const prevRaw = isRecord(existing.rawJson) ? existing.rawJson : {};
  const baseCurrency = loadReportBusinessInfo(db).baseCurrency;

  switch (resource) {
    case "clients": {
      const organization = body.organization !== undefined ? str(body.organization) : (existing.organization as string | null);
      const firstName = (body.firstName ?? body.fname) !== undefined ? str(body.firstName ?? body.fname) : (existing.firstName as string | null);
      const lastName = (body.lastName ?? body.lname) !== undefined ? str(body.lastName ?? body.lname) : (existing.lastName as string | null);
      const email = body.email !== undefined ? str(body.email) : (existing.email as string | null);
      const busPhone = (body.busPhone ?? body.bus_phone ?? body.phone) !== undefined ? str(body.busPhone ?? body.bus_phone ?? body.phone) : (existing.busPhone as string | null);
      const mobPhone = (body.mobPhone ?? body.mob_phone) !== undefined ? str(body.mobPhone ?? body.mob_phone) : (existing.mobPhone as string | null);
      const pStreet = (body.pStreet ?? body.p_street ?? body.street) !== undefined ? str(body.pStreet ?? body.p_street ?? body.street) : (existing.pStreet as string | null);
      const pStreet2 = (body.pStreet2 ?? body.p_street2 ?? body.street2) !== undefined ? str(body.pStreet2 ?? body.p_street2 ?? body.street2) : (existing.pStreet2 as string | null);
      const pCity = (body.pCity ?? body.p_city ?? body.city) !== undefined ? str(body.pCity ?? body.p_city ?? body.city) : (existing.pCity as string | null);
      const pProvince = (body.pProvince ?? body.p_province ?? body.province) !== undefined ? str(body.pProvince ?? body.p_province ?? body.province) : (existing.pProvince as string | null);
      const pCode = (body.pCode ?? body.p_code ?? body.postalCode) !== undefined ? str(body.pCode ?? body.p_code ?? body.postalCode) : (existing.pCode as string | null);
      const pCountry = (body.pCountry ?? body.p_country ?? body.country) !== undefined ? str(body.pCountry ?? body.p_country ?? body.country) : (existing.pCountry as string | null);
      const currencyCode = (body.currencyCode ?? body.currency_code) !== undefined ? str(body.currencyCode ?? body.currency_code) : (existing.currencyCode as string | null);
      const note = (body.note ?? body.notes) !== undefined ? str(body.note ?? body.notes) : (existing.note as string | null);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);

      const nextRaw = {
        ...prevRaw,
        organization: organization ?? "",
        fname: firstName ?? "",
        lname: lastName ?? "",
        email: email ?? "",
        bus_phone: busPhone ?? "",
        mob_phone: mobPhone ?? "",
        p_street: pStreet ?? "",
        p_street2: pStreet2 ?? "",
        p_city: pCity ?? "",
        p_province: pProvince ?? "",
        p_code: pCode ?? "",
        p_country: pCountry ?? "",
        currency_code: currencyCode ?? baseCurrency,
        note,
        vis_state: visibilityState ?? 0,
        updated: nowFb,
      };

      db.update(clients)
        .set({
          organization,
          firstName,
          lastName,
          email,
          phone: busPhone ?? mobPhone ?? (existing.phone as string | null),
          busPhone,
          mobPhone,
          pStreet,
          pStreet2,
          pCity,
          pProvince,
          pCode,
          pCountry,
          currencyCode,
          note,
          visibilityState,
          updatedAt: nowFb,
          rawJson: nextRaw,
        })
        .where(eq(clients.sourceId, sourceId))
        .run();

      return getResource(db, "clients", sourceId);
    }

    case "invoices": {
      const clientSourceId =
        str(body.clientSourceId ?? body.customerid ?? body.clientid) ?? (existing.clientSourceId as string | null);
      const currency =
        str(body.currencyCode ?? body.currency_code) ?? (existing.currencyCode as string | null) ?? baseCurrency;
      const createDate =
        str(body.createDate ?? body.create_date) ?? (existing.createDate as string | null);
      const dueDate =
        str(body.dueDate ?? body.due_date) ?? (existing.dueDate as string | null);
      const invoiceNumber =
        str(body.invoiceNumber ?? body.invoice_number) ?? (existing.invoiceNumber as string | null);

      const hasLinesUpdate = Array.isArray(body.lines);
      const hasDiscountUpdate = body.discountValue !== undefined || body.discount_value !== undefined;
      const linesInput = hasLinesUpdate
        ? body
        : {
            ...body,
            discountValue: body.discountValue ?? body.discount_value ?? existing.discountValue,
            lines: existing.lines,
          };

      const math =
        hasLinesUpdate || hasDiscountUpdate || body.amount !== undefined
          ? computeDocumentLinesAndTotals(linesInput, body.amount ?? existing.amount)
          : null;

      const totalAmount = math ? math.totalAmount : num(existing.amount);
      const discountRate = math ? math.discountRate : num(existing.discountValue);
      const discountAmount = math ? math.discountAmount : Math.abs(num(existing.discountTotal));

      const reqStatus = str(body.status ?? body.v3Status ?? body.displayStatus);
      let displayStatus = (existing.displayStatus as string | null) ?? "draft";
      if (reqStatus === "draft" || reqStatus === "1") displayStatus = "draft";
      else if (reqStatus === "sent" || reqStatus === "2") displayStatus = "sent";
      else if (reqStatus === "viewed" || reqStatus === "3") displayStatus = "viewed";

      const visibilityState =
        (body.visibilityState ?? body.vis_state) !== undefined
          ? Number(body.visibilityState ?? body.vis_state)
          : (existing.visibilityState as number | null) ?? 0;

      const projectLinkUpdate = (body.projectSourceId ?? body.project_id ?? body.projectid) !== undefined;
      const nextProjectSourceId = projectLinkUpdate ? str(body.projectSourceId ?? body.project_id ?? body.projectid) : null;
      const nextRaw: Record<string, unknown> = {
        ...prevRaw,
        ...(projectLinkUpdate
          ? { projectSourceId: nextProjectSourceId, project_id: nextProjectSourceId ? Number(nextProjectSourceId) || nextProjectSourceId : null }
          : {}),
        invoice_number: invoiceNumber,
        customerid: clientSourceId ? Number(clientSourceId) || clientSourceId : prevRaw.customerid,
        create_date: createDate,
        due_date: dueDate,
        currency_code: currency,
        discount_value: String(discountRate),
        discount_total: moneyObj(discountAmount > 0 ? -discountAmount : 0, currency),
        amount: moneyObj(totalAmount, currency),
        notes: body.notes !== undefined ? str(body.notes) ?? "" : prevRaw.notes,
        terms: body.terms !== undefined ? str(body.terms) ?? "" : prevRaw.terms,
        po_number: (body.poNumber ?? body.po_number) !== undefined ? str(body.poNumber ?? body.po_number) : prevRaw.po_number,
        description: body.description !== undefined ? str(body.description) ?? "" : prevRaw.description,
        display_status: displayStatus,
        vis_state: visibilityState,
        updated: nowFb,
      };

      // A discount change re-spreads the discount over the lines, so each line's tax changes too:
      // rewrite the lines then as well, not only when new lines were sent.
      if ((hasLinesUpdate || hasDiscountUpdate) && math) {
        const numId = Number(sourceId) || 0;
        const rawLines = math.lines.map((l) => ({
          lineid: l.position,
          invoiceid: numId,
          taskno: l.position,
          type: Number(l.lineType) || 0,
          name: l.name ?? "",
          description: l.description ?? "",
          qty: String(l.qty),
          unit_cost: moneyObj(l.unitCost, currency),
          amount: moneyObj(l.lineSubtotal, currency),
          taxName1: l.taxName1,
          taxAmount1: String(l.taxRate1),
          taxName2: l.taxName2,
          taxAmount2: String(l.taxRate2),
          compounded_tax: l.compoundedTax,
          modern_time_entries: l.modernTimeEntries,
          expenseid: l.expenseSourceId ? Number(l.expenseSourceId) || 0 : 0,
          updated: nowFb,
        }));
        nextRaw.lines = rawLines;

        db.delete(invoiceLines).where(eq(invoiceLines.invoiceSourceId, sourceId)).run();
        for (let i = 0; i < math.lines.length; i++) {
          const l = math.lines[i];
          db.insert(invoiceLines)
            .values({
              invoiceSourceId: sourceId,
              sourceId: String(l.position),
              position: l.position,
              lineType: l.lineType,
              name: l.name,
              description: l.description,
              quantity: String(l.qty),
              unitCostAmount: fmt2(l.unitCost),
              unitCostCurrencyCode: currency,
              amount: fmt2(l.lineSubtotal),
              currencyCode: currency,
              taxName1: l.taxName1,
              taxRate1: String(l.taxRate1),
              taxAmount1: fmt2(l.taxAmount1),
              taxName2: l.taxName2,
              taxRate2: String(l.taxRate2),
              taxAmount2: fmt2(l.taxAmount2),
              compoundedTax: l.compoundedTax,
              modernTimeEntriesJson: l.modernTimeEntries,
              expenseSourceId: l.expenseSourceId,
              itemSourceId: l.itemSourceId,
              taskSourceId: l.taskSourceId,
              updatedAt: nowFb,
              rawJson: rawLines[i],
            })
            .run();
        }
      }

      db.update(invoices)
        .set({
          clientSourceId,
          invoiceNumber,
          createDate,
          dueDate,
          currencyCode: currency,
          description: body.description !== undefined ? str(body.description) : (existing.description as string | null),
          notes: body.notes !== undefined ? str(body.notes) : (existing.notes as string | null),
          terms: body.terms !== undefined ? str(body.terms) : (existing.terms as string | null),
          poNumber: (body.poNumber ?? body.po_number) !== undefined ? str(body.poNumber ?? body.po_number) : (existing.poNumber as string | null),
          discountValue: String(discountRate),
          discountTotal: fmt2(discountAmount > 0 ? -discountAmount : 0),
          amount: fmt2(totalAmount),
          displayStatus,
          status: reqStatus ?? (existing.status as string | null),
          visibilityState,
          updatedAt: nowFb,
          rawJson: nextRaw,
        })
        .where(eq(invoices.sourceId, sourceId))
        .run();

      // Recompute invoice paidAmount, outstanding, paymentStatus, v3Status without wiping partial payments!
      return recomputeInvoiceBalances(db, sourceId);
    }

    case "estimates": {
      const clientSourceId =
        str(body.clientSourceId ?? body.customerid ?? body.clientid) ?? (existing.clientSourceId as string | null);
      const currency =
        str(body.currencyCode ?? body.currency_code) ?? (existing.currencyCode as string | null) ?? baseCurrency;
      const createDate =
        str(body.createDate ?? body.create_date) ?? (existing.createDate as string | null);
      const estimateNumber =
        str(body.estimateNumber ?? body.estimate_number) ?? (existing.estimateNumber as string | null);

      const hasLinesUpdate = Array.isArray(body.lines);
      const hasDiscountUpdate = body.discountValue !== undefined || body.discount_value !== undefined;
      const linesInput = hasLinesUpdate
        ? body
        : {
            ...body,
            discountValue: body.discountValue ?? body.discount_value ?? existing.discountValue,
            lines: existing.lines,
          };

      const math =
        hasLinesUpdate || hasDiscountUpdate || body.amount !== undefined
          ? computeDocumentLinesAndTotals(linesInput, body.amount ?? existing.amount)
          : null;

      const totalAmount = math ? math.totalAmount : num(existing.amount);
      const discountRate = math ? math.discountRate : num(existing.discountValue);
      const discountAmount = math ? math.discountAmount : Math.abs(num(existing.discountTotal));
      const uiStatus = str(body.uiStatus ?? body.ui_status ?? body.status) ?? (existing.uiStatus as string | null) ?? "draft";
      const displayStatus = uiStatus === "draft" ? "draft" : "sent";
      const visibilityState =
        (body.visibilityState ?? body.vis_state) !== undefined
          ? Number(body.visibilityState ?? body.vis_state)
          : (existing.visibilityState as number | null) ?? 0;

      const nextRaw: Record<string, unknown> = {
        ...prevRaw,
        estimate_number: estimateNumber,
        customerid: clientSourceId ? Number(clientSourceId) || clientSourceId : prevRaw.customerid,
        create_date: createDate,
        currency_code: currency,
        discount_value: String(discountRate),
        discount_total: moneyObj(discountAmount > 0 ? -discountAmount : 0, currency),
        amount: moneyObj(totalAmount, currency),
        ui_status: uiStatus,
        display_status: displayStatus,
        notes: body.notes !== undefined ? str(body.notes) ?? "" : prevRaw.notes,
        terms: body.terms !== undefined ? str(body.terms) ?? "" : prevRaw.terms,
        po_number: (body.poNumber ?? body.po_number) !== undefined ? str(body.poNumber ?? body.po_number) : prevRaw.po_number,
        description: body.description !== undefined ? str(body.description) ?? "" : prevRaw.description,
        vis_state: visibilityState,
        updated: nowFb,
      };

      if (hasLinesUpdate && math) {
        const numId = Number(sourceId) || 0;
        const rawLines = math.lines.map((l) => ({
          lineid: l.position,
          estimateid: numId,
          type: Number(l.lineType) || 0,
          name: l.name ?? "",
          description: l.description ?? "",
          qty: String(l.qty),
          unit_cost: moneyObj(l.unitCost, currency),
          amount: moneyObj(l.lineSubtotal, currency),
          taxName1: l.taxName1,
          taxAmount1: String(l.taxRate1),
          taxName2: l.taxName2,
          taxAmount2: String(l.taxRate2),
          compounded_tax: l.compoundedTax,
        }));
        nextRaw.lines = rawLines;

        db.delete(estimateLines).where(eq(estimateLines.estimateSourceId, sourceId)).run();
        for (let i = 0; i < math.lines.length; i++) {
          const l = math.lines[i];
          db.insert(estimateLines)
            .values({
              estimateSourceId: sourceId,
              sourceId: String(l.position),
              position: l.position,
              lineType: l.lineType,
              name: l.name,
              description: l.description,
              quantity: String(l.qty),
              unitCostAmount: fmt2(l.unitCost),
              unitCostCurrencyCode: currency,
              amount: fmt2(l.lineSubtotal),
              currencyCode: currency,
              taxName1: l.taxName1,
              taxRate1: String(l.taxRate1),
              taxAmount1: fmt2(l.taxAmount1),
              taxName2: l.taxName2,
              taxRate2: String(l.taxRate2),
              taxAmount2: fmt2(l.taxAmount2),
              compoundedTax: l.compoundedTax,
              itemSourceId: l.itemSourceId,
              taskSourceId: l.taskSourceId,
              rawJson: rawLines[i],
            })
            .run();
        }
      }

      db.update(estimates)
        .set({
          clientSourceId,
          estimateNumber,
          createDate,
          currencyCode: currency,
          status: uiStatus,
          uiStatus,
          v3Status: uiStatus,
          displayStatus,
          description: body.description !== undefined ? str(body.description) : (existing.description as string | null),
          notes: body.notes !== undefined ? str(body.notes) : (existing.notes as string | null),
          terms: body.terms !== undefined ? str(body.terms) : (existing.terms as string | null),
          poNumber: (body.poNumber ?? body.po_number) !== undefined ? str(body.poNumber ?? body.po_number) : (existing.poNumber as string | null),
          discountValue: String(discountRate),
          discountTotal: fmt2(discountAmount > 0 ? -discountAmount : 0),
          amount: fmt2(totalAmount),
          visibilityState,
          updatedAt: nowFb,
          rawJson: nextRaw,
        })
        .where(eq(estimates.sourceId, sourceId))
        .run();

      return getResource(db, "estimates", sourceId);
    }

    case "payments": {
      if (body.amount !== undefined && !(num(body.amount) > 0)) throw httpError(400, "Payment amount must be greater than 0");
      const amountVal = body.amount !== undefined ? fmt2(body.amount) : (existing.amount as string);
      const currency = str(body.currencyCode ?? body.currency_code) ?? (existing.currencyCode as string) ?? baseCurrency;
      const type = str(body.type) ?? (existing.type as string | null);
      const dateVal = str(body.date) ?? (existing.date as string | null);
      const note = (body.note ?? body.notes) !== undefined ? str(body.note ?? body.notes) : (existing.note as string | null);
      const invoiceSourceId = str(body.invoiceSourceId ?? body.invoiceid) ?? (existing.invoiceSourceId as string | null);
      const clientSourceId = str(body.clientSourceId ?? body.clientid) ?? (existing.clientSourceId as string | null);
      const previousInvoiceSourceId = (existing.invoiceSourceId as string | null) ?? null;
      if (invoiceSourceId) {
        const target = db.select().from(invoices).where(eq(invoices.sourceId, invoiceSourceId)).get();
        if (!target) throw httpError(404, "Invoice not found");
        assertPaymentCurrency(target.currencyCode || baseCurrency, currency);
      }
      if (existing.creditNoteSourceId) {
        // A payment made from a credit note spends that credit: an edit gets the same checks as creating it.
        if (invoiceSourceId !== previousInvoiceSourceId) throw httpError(400, "A payment from a credit note can't be moved to another invoice. Delete it and apply the credit again.");
        const cn = db.select().from(creditNotes).where(eq(creditNotes.sourceId, String(existing.creditNoteSourceId))).get();
        const oldAmount = round2(num(existing.amount));
        const newAmount = round2(num(amountVal));
        if (cn && newAmount > oldAmount) {
          const remaining = round2(num(cn.remainingAmount ?? cn.amount));
          if (newAmount - oldAmount > remaining) throw httpError(400, `The credit only has ${fmt2(remaining)} remaining`);
          const inv = invoiceSourceId ? db.select().from(invoices).where(eq(invoices.sourceId, invoiceSourceId)).get() : null;
          if (inv) {
            const outstanding = round2(num(formatInvoiceRow(inv, [], undefined, baseCurrency).outstanding));
            if (newAmount - oldAmount > outstanding) throw httpError(400, `The invoice only has ${fmt2(outstanding)} outstanding`);
          }
        }
      }
      const visibilityState =
        (body.visibilityState ?? body.vis_state) !== undefined
          ? Number(body.visibilityState ?? body.vis_state)
          : (existing.visibilityState as number | null) ?? 0;

      const nextRaw = {
        ...prevRaw,
        amount: moneyObj(amountVal, currency),
        type,
        date: dateVal,
        note: note ?? "",
        vis_state: visibilityState,
        updated: nowFb,
      };

      db.update(payments)
        .set({
          invoiceSourceId,
          clientSourceId,
          amount: amountVal,
          currencyCode: currency,
          type,
          date: dateVal,
          note,
          visibilityState,
          updatedAt: nowFb,
          rawJson: nextRaw,
        })
        .where(eq(payments.sourceId, sourceId))
        .run();

      if (existing.creditNoteSourceId) {
        recomputeCreditNoteBalance(db, String(existing.creditNoteSourceId));
      }
      // Moved to another invoice: the one it came from is owed again.
      if (previousInvoiceSourceId && previousInvoiceSourceId !== invoiceSourceId) {
        recomputeInvoiceBalances(db, previousInvoiceSourceId);
      }
      if (invoiceSourceId) {
        recomputeInvoiceBalances(db, invoiceSourceId);
      } else if (clientSourceId) {
        recomputeClientBalances(db, clientSourceId);
      }
      return getResource(db, "payments", sourceId);
    }

    case "expenses": {
      const vendor = body.vendor !== undefined ? str(body.vendor) : (existing.vendor as string | null);
      const notes = (body.notes ?? body.description) !== undefined ? str(body.notes ?? body.description) : (existing.notes as string | null);
      const categorySourceId = (body.categorySourceId ?? body.categoryid) !== undefined ? str(body.categorySourceId ?? body.categoryid) : (existing.categorySourceId as string | null);
      const clientSourceId = (body.clientSourceId ?? body.clientid) !== undefined ? str(body.clientSourceId ?? body.clientid) : (existing.clientSourceId as string | null);
      const projectSourceId = (body.projectSourceId ?? body.projectid) !== undefined ? str(body.projectSourceId ?? body.projectid) : (existing.projectSourceId as string | null);
      const amountVal = body.amount !== undefined ? fmt2(body.amount) : (existing.amount as string);
      const currency = str(body.currencyCode ?? body.currency_code) ?? (existing.currencyCode as string) ?? baseCurrency;
      const dateVal = str(body.date) ?? (existing.date as string | null);
      const billable = body.billable !== undefined ? Boolean(body.billable) : Boolean(existing.billable);
      const isDuplicate = (body.isDuplicate ?? body.isduplicate) !== undefined ? Boolean(body.isDuplicate ?? body.isduplicate) : Boolean(existing.isDuplicate);
      const visibilityState =
        (body.visibilityState ?? body.vis_state) !== undefined
          ? Number(body.visibilityState ?? body.vis_state)
          : (existing.visibilityState as number | null) ?? 0;

      const nextRaw = {
        ...prevRaw,
        vendor,
        notes: notes ?? "",
        categoryid: categorySourceId ? Number(categorySourceId) || categorySourceId : prevRaw.categoryid,
        amount: moneyObj(amountVal, currency),
        date: dateVal,
        billable,
        isduplicate: isDuplicate,
        vis_state: visibilityState,
        updated: nowFb,
      };

      db.update(expenses)
        .set({
          vendor,
          notes,
          categorySourceId,
          clientSourceId,
          projectSourceId,
          amount: amountVal,
          currencyCode: currency,
          date: dateVal,
          billable,
          isDuplicate,
          visibilityState,
          updatedAt: nowFb,
          rawJson: nextRaw,
        })
        .where(eq(expenses.sourceId, sourceId))
        .run();

      return getResource(db, "expenses", sourceId);
    }

    case "items": {
      const name = (body.name ?? body.title) !== undefined ? str(body.name ?? body.title) : (existing.name as string | null);
      const description = body.description !== undefined ? str(body.description) : (existing.description as string | null);
      const sku = body.sku !== undefined ? str(body.sku) : (existing.sku as string | null);
      const quantity = (body.quantity ?? body.qty) !== undefined ? str(body.quantity ?? body.qty) : (existing.quantity as string | null);
      const unitCostAmount = (body.unitCostAmount ?? body.unit_cost ?? body.unitCost ?? body.amount ?? body.rate) !== undefined
        ? fmt2(body.unitCostAmount ?? body.unit_cost ?? body.unitCost ?? body.amount ?? body.rate)
        : (existing.unitCostAmount as string | null);
      const currency = str(body.unitCostCurrencyCode ?? body.currencyCode) ?? (existing.unitCostCurrencyCode as string | null) ?? baseCurrency;
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);

      const nextRaw = {
        ...prevRaw,
        name,
        description,
        sku,
        qty: quantity,
        unit_cost: moneyObj(unitCostAmount ?? 0, currency),
        vis_state: visibilityState ?? 0,
        updated: nowFb,
      };

      db.update(items)
        .set({
          name,
          description,
          sku,
          quantity,
          unitCostAmount,
          unitCostCurrencyCode: currency,
          visibilityState,
          updatedAt: nowFb,
          rawJson: nextRaw,
        })
        .where(eq(items.sourceId, sourceId))
        .run();
      return getResource(db, "items", sourceId);
    }

    case "taxes": {
      const name = (body.name ?? body.title) !== undefined ? str(body.name ?? body.title) : (existing.name as string | null);
      const amount = (body.amount ?? body.rate) !== undefined ? str(body.amount ?? body.rate) : (existing.amount as string | null);
      const number = (body.number ?? body.taxNumber) !== undefined ? str(body.number ?? body.taxNumber) : (existing.number as string | null);
      const compound = body.compound !== undefined ? Boolean(body.compound) : Boolean(existing.compound);
      const nextRaw = { ...prevRaw, name, amount, number, compound, updated: nowFb };
      db.update(taxes)
        .set({ name, amount, number, compound, updatedAt: nowFb, rawJson: nextRaw })
        .where(eq(taxes.sourceId, sourceId))
        .run();
      return getResource(db, "taxes", sourceId);
    }

    case "projects": {
      const title = (body.title ?? body.name) !== undefined ? str(body.title ?? body.name) : (existing.title as string | null);
      const description = body.description !== undefined ? str(body.description) : (existing.description as string | null);
      const clientSourceId = (body.clientSourceId ?? body.client_id) !== undefined ? str(body.clientSourceId ?? body.client_id) : (existing.clientSourceId as string | null);
      const projectType = (body.projectType ?? body.project_type) !== undefined ? str(body.projectType ?? body.project_type) : (existing.projectType as string | null);
      const billingMethod = (body.billingMethod ?? body.billing_method) !== undefined ? str(body.billingMethod ?? body.billing_method) : (existing.billingMethod as string | null);
      const fixedPriceAmount = (body.fixedPriceAmount ?? body.fixed_price) !== undefined ? fmt2(body.fixedPriceAmount ?? body.fixed_price) : (existing.fixedPriceAmount as string | null);
      const rateAmount = (body.rateAmount ?? body.rate) !== undefined ? fmt2(body.rateAmount ?? body.rate) : (existing.rateAmount as string | null);
      const dueDate = (body.dueDate ?? body.due_date) !== undefined ? str(body.dueDate ?? body.due_date) : (existing.dueDate as string | null);
      const complete = body.complete !== undefined ? Boolean(body.complete) : Boolean(existing.complete);
      const active = body.active !== undefined ? Boolean(body.active) : body.visibilityState === 2 ? false : Boolean(existing.active ?? true);

      const nextRaw = {
        ...prevRaw,
        title,
        description,
        client_id: clientSourceId ? Number(clientSourceId) || clientSourceId : null,
        project_type: projectType,
        billing_method: billingMethod,
        fixed_price: fixedPriceAmount,
        rate: rateAmount,
        due_date: dueDate,
        complete,
        active,
        updated_at: nowIso.slice(0, 19),
      };

      db.update(projects)
        .set({
          title,
          description,
          clientSourceId,
          projectType,
          billingMethod,
          fixedPriceAmount,
          rateAmount,
          dueDate,
          complete,
          active,
          updatedAt: nowIso.slice(0, 19),
          rawJson: nextRaw,
        })
        .where(eq(projects.sourceId, sourceId))
        .run();
      return getResource(db, "projects", sourceId);
    }

    case "services": {
      const name = (body.name ?? body.title) !== undefined ? str(body.name ?? body.title) : (existing.name as string | null);
      const billable = body.billable !== undefined ? Boolean(body.billable) : Boolean(existing.billable);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw: Record<string, unknown> = { ...prevRaw, name, billable, vis_state: visibilityState ?? 0 };
      if (body.description !== undefined) nextRaw.description = str(body.description) ?? "";
      if ((body.tax1 ?? body.taxSourceId ?? body.tax_id) !== undefined) nextRaw.tax1 = str(body.tax1 ?? body.taxSourceId ?? body.tax_id);
      db.update(services)
        .set({ name, billable, visibilityState, rawJson: nextRaw })
        .where(eq(services.sourceId, sourceId))
        .run();
      if (body.rate !== undefined || body.amount !== undefined) {
        const rateVal = fmt2(body.rate ?? body.amount);
        const currency = str(body.currencyCode ?? body.currency_code) ?? baseCurrency;
        db.delete(serviceRates).where(eq(serviceRates.serviceSourceId, sourceId)).run();
        db.insert(serviceRates)
          .values({
            serviceSourceId: sourceId,
            amount: rateVal,
            currencyCode: currency,
            rawJson: { service_rate: { rate: rateVal, service_id: Number(sourceId) || sourceId, business_id: loadReportBusinessInfo(db).businessSourceId } },
          })
          .run();
      }
      return getResource(db, "services", sourceId);
    }

    case "tasks": {
      const name = (body.name ?? body.tname ?? body.title) !== undefined ? str(body.name ?? body.tname ?? body.title) : (existing.name as string | null);
      const description = (body.description ?? body.tdesc) !== undefined ? str(body.description ?? body.tdesc) : (existing.description as string | null);
      const billable = body.billable !== undefined ? Boolean(body.billable) : Boolean(existing.billable);
      const rateAmount = (body.rateAmount ?? body.rate ?? body.amount) !== undefined ? fmt2(body.rateAmount ?? body.rate ?? body.amount) : (existing.rateAmount as string | null);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw = { ...prevRaw, name, tname: name, description, tdesc: description, billable, rate: moneyObj(rateAmount ?? 0, baseCurrency), vis_state: visibilityState ?? 0, updated: nowFb };
      db.update(tasks)
        .set({ name, description, billable, rateAmount, visibilityState, rawJson: nextRaw })
        .where(eq(tasks.sourceId, sourceId))
        .run();
      return getResource(db, "tasks", sourceId);
    }

    case "timeEntries": {
      const duration = body.duration !== undefined ? Math.round(num(body.duration)) : (existing.duration as number | null);
      const note = (body.note ?? body.notes ?? body.description) !== undefined ? str(body.note ?? body.notes ?? body.description) : (existing.note as string | null);
      const billable = body.billable !== undefined ? Boolean(body.billable) : Boolean(existing.billable);
      const billed = body.billed !== undefined ? Boolean(body.billed) : Boolean(existing.billed);
      const isLogged = (body.isLogged ?? body.is_logged) !== undefined ? Boolean(body.isLogged ?? body.is_logged) : Boolean(existing.isLogged);
      const activeTimer = (body.activeTimer ?? body.active_timer) !== undefined ? Boolean(body.activeTimer ?? body.active_timer) : Boolean(existing.activeTimer);
      const clientSourceId = (body.clientSourceId ?? body.client_id) !== undefined ? str(body.clientSourceId ?? body.client_id) : (existing.clientSourceId as string | null);
      const projectSourceId = (body.projectSourceId ?? body.project_id) !== undefined ? str(body.projectSourceId ?? body.project_id) : (existing.projectSourceId as string | null);
      const serviceSourceId = (body.serviceSourceId ?? body.service_id) !== undefined ? str(body.serviceSourceId ?? body.service_id) : (existing.serviceSourceId as string | null);
      const taskSourceId = (body.taskSourceId ?? body.task_id) !== undefined ? str(body.taskSourceId ?? body.task_id) : (existing.taskSourceId as string | null);
      const invoiceSourceId = (body.invoiceSourceId ?? body.invoice_id) !== undefined ? str(body.invoiceSourceId ?? body.invoice_id) : (existing.invoiceSourceId as string | null);

      const nextRaw = {
        ...prevRaw,
        invoice_id: invoiceSourceId ? Number(invoiceSourceId) || invoiceSourceId : null,
        duration,
        note: note ?? "",
        billable,
        billed,
        is_logged: isLogged,
        client_id: clientSourceId ? Number(clientSourceId) || clientSourceId : null,
        project_id: projectSourceId ? Number(projectSourceId) || projectSourceId : null,
        service_id: serviceSourceId ? Number(serviceSourceId) || serviceSourceId : null,
        task_id: taskSourceId ? Number(taskSourceId) || taskSourceId : null,
      };

      db.update(timeEntries)
        .set({
          duration,
          note,
          billable,
          billed,
          isLogged,
          activeTimer,
          clientSourceId,
          projectSourceId,
          serviceSourceId,
          taskSourceId,
          invoiceSourceId,
          rawJson: nextRaw,
        })
        .where(eq(timeEntries.sourceId, sourceId))
        .run();

      if (projectSourceId) recomputeProjectTotals(db, projectSourceId);
      return getResource(db, "timeEntries", sourceId);
    }

    case "bills": {
      const amount = body.amount !== undefined ? fmt2(body.amount) : (existing.amount as string | null);
      const status = body.status !== undefined ? str(body.status) : (existing.status as string | null);
      const notes = body.notes !== undefined ? str(body.notes) : (existing.notes as string | null);
      const dueDate = (body.dueDate ?? body.due_date) !== undefined ? str(body.dueDate ?? body.due_date) : (existing.dueDate as string | null);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw = { ...prevRaw, ...body, vis_state: visibilityState ?? 0 };
      db.update(bills)
        .set({ amount, status, notes, dueDate, visibilityState, rawJson: nextRaw })
        .where(eq(bills.sourceId, sourceId))
        .run();
      return getResource(db, "bills", sourceId);
    }

    case "billVendors": {
      const name = (body.name ?? body.vendor_name ?? body.organization) !== undefined ? str(body.name ?? body.vendor_name ?? body.organization) : (existing.name as string | null);
      const email = body.email !== undefined ? str(body.email) : (existing.email as string | null);
      const phone = body.phone !== undefined ? str(body.phone) : (existing.phone as string | null);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw = { ...prevRaw, name, vendor_name: name, email, phone, vis_state: visibilityState ?? 0 };
      db.update(billVendors)
        .set({ name, email, phone, visibilityState, rawJson: nextRaw })
        .where(eq(billVendors.sourceId, sourceId))
        .run();
      return getResource(db, "billVendors", sourceId);
    }

    case "creditNotes": {
      const description = body.description !== undefined ? str(body.description) : (existing.description as string | null);
      const notes = body.notes !== undefined ? str(body.notes) : (existing.notes as string | null);
      const amount = body.amount !== undefined ? fmt2(body.amount) : (existing.amount as string | null);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw = { ...prevRaw, description, notes, vis_state: visibilityState ?? 0 };
      db.update(creditNotes)
        .set({ description, notes, amount, visibilityState, rawJson: nextRaw })
        .where(eq(creditNotes.sourceId, sourceId))
        .run();
      recomputeCreditNoteBalance(db, sourceId);
      return getResource(db, "creditNotes", sourceId);
    }

    case "otherIncome":
    case "otherIncomes": {
      const categoryName = (body.categoryName ?? body.category_name) !== undefined ? str(body.categoryName ?? body.category_name) : (existing.categoryName as string | null);
      const paymentType = (body.paymentType ?? body.payment_type) !== undefined ? str(body.paymentType ?? body.payment_type) : (existing.paymentType as string | null);
      const sourceName = (body.sourceName ?? body.source) !== undefined ? str(body.sourceName ?? body.source) : (existing.sourceName as string | null);
      const amount = body.amount !== undefined ? fmt2(body.amount) : (existing.amount as string | null);
      const date = body.date !== undefined ? str(body.date) : (existing.date as string | null);
      const note = (body.note ?? body.notes) !== undefined ? str(body.note ?? body.notes) : (existing.note as string | null);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw = { ...prevRaw, category_name: categoryName, payment_type: paymentType, source: sourceName, date, note, vis_state: visibilityState ?? 0, updated: nowFb };
      db.update(otherIncomes)
        .set({ categoryName, paymentType, sourceName, amount, date, note, visibilityState, updatedAt: nowFb, rawJson: nextRaw })
        .where(eq(otherIncomes.sourceId, sourceId))
        .run();
      return getResource(db, "otherIncomes", sourceId);
    }

    case "checkoutLinks": {
      const name = (body.name ?? body.title) !== undefined ? str(body.name ?? body.title) : (existing.name as string | null);
      const description = body.description !== undefined ? str(body.description) : (existing.description as string | null);
      const amount = body.amount !== undefined ? fmt2(body.amount) : (existing.amount as string | null);
      const active = body.active !== undefined ? Boolean(body.active) : Boolean(existing.active);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw = { ...prevRaw, name, description, active, vis_state: visibilityState ?? 0 };
      db.update(checkoutLinks)
        .set({ name, description, amount, active, visibilityState, rawJson: nextRaw })
        .where(eq(checkoutLinks.sourceId, sourceId))
        .run();
      return getResource(db, "checkoutLinks", sourceId);
    }

    case "invoiceProfiles":
    case "recurringProfiles": {
      const description = body.description !== undefined ? str(body.description) : (existing.description as string | null);
      const frequency = body.frequency !== undefined ? str(body.frequency) : (existing.frequency as string | null);
      const status = body.status !== undefined ? str(body.status) : (existing.status as string | null);
      const amount = body.amount !== undefined ? fmt2(body.amount) : (existing.amount as string | null);
      const nextDate = (body.nextDate ?? body.next_date) !== undefined ? str(body.nextDate ?? body.next_date) : (existing.nextDate as string | null);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw = { ...prevRaw, description, frequency, status, vis_state: visibilityState ?? 0, updated: nowFb };
      db.update(recurringProfiles)
        .set({ description, frequency, status, amount, nextDate, visibilityState, updatedAt: nowFb, rawJson: nextRaw })
        .where(eq(recurringProfiles.sourceId, sourceId))
        .run();
      return getResource(db, "recurringProfiles", sourceId);
    }

    case "retainers": {
      const title = (body.title ?? body.name) !== undefined ? str(body.title ?? body.name) : (existing.title as string | null);
      const status = body.status !== undefined ? str(body.status) : (existing.status as string | null);
      const amount = body.amount !== undefined ? fmt2(body.amount) : (existing.amount as string | null);
      const visibilityState = (body.visibilityState ?? body.vis_state) !== undefined ? Number(body.visibilityState ?? body.vis_state) : (existing.visibilityState as number | null);
      const nextRaw = { ...prevRaw, title, status, vis_state: visibilityState ?? 0 };
      db.update(retainers)
        .set({ title, status, amount, visibilityState, updatedAt: nowFb, rawJson: nextRaw })
        .where(eq(retainers.sourceId, sourceId))
        .run();
      return getResource(db, "retainers", sourceId);
    }

    case "journalEntryAccounts": {
      const accountName =
        (body.accountName ?? body.account_name ?? body.name ?? body.title) !== undefined
          ? str(body.accountName ?? body.account_name ?? body.name ?? body.title)
          : (existing.accountName as string | null);
      if (!accountName) throw new Error("Account name is required");
      const accountNumber =
        (body.accountNumber ?? body.account_number) !== undefined
          ? str(body.accountNumber ?? body.account_number)
          : (existing.accountNumber as string | null);
      if (!accountNumber) throw new Error("Account number is required");
      const typeIn = str(body.accountType ?? body.account_type ?? body.type);
      const accountType = typeIn ? normalizeAccountType(typeIn) : (existing.accountType as string | null);
      if (!accountType) throw new Error("Account type must be one of asset, liability, equity, income or expense");
      const currencyCode = str(body.currencyCode ?? body.currency_code) ?? (existing.currencyCode as string | null);
      db.update(journalEntryAccounts)
        .set({
          accountName,
          name: accountName,
          accountNumber,
          accountType,
          currencyCode,
          rawJson: { ...prevRaw, account_name: accountName, account_number: accountNumber, account_type: accountType },
        })
        .where(eq(journalEntryAccounts.sourceId, sourceId))
        .run();
      return getResource(db, "journalEntryAccounts", sourceId);
    }

    case "journalEntrySubAccounts": {
      const name =
        (body.name ?? body.account_sub_name ?? body.title) !== undefined
          ? str(body.name ?? body.account_sub_name ?? body.title)
          : (existing.name as string | null);
      if (!name) throw new Error("Sub-account name is required");
      const subAccountNumber =
        (body.subAccountNumber ?? body.account_sub_number) !== undefined
          ? str(body.subAccountNumber ?? body.account_sub_number)
          : (existing.subAccountNumber as string | null);
      db.update(journalEntrySubAccounts)
        .set({
          name,
          subAccountNumber,
          rawJson: { ...prevRaw, account_sub_name: name, account_sub_number: subAccountNumber },
        })
        .where(eq(journalEntrySubAccounts.sourceId, sourceId))
        .run();
      return getResource(db, "journalEntrySubAccounts", sourceId);
    }

    case "serviceRates":
      // A service has a single rate row; updating replaces it.
      return createTypedResource(db, "serviceRates", {
        ...body,
        serviceSourceId: str(body.serviceSourceId ?? body.service_id) ?? sourceId.replace(/^services:/, ""),
      });

    case "bankConnections": {
      const pick = (camel: string, snake: string) =>
        body[camel] !== undefined || body[snake] !== undefined ? str(body[camel] ?? body[snake]) : (existing[camel] as string | null);
      const nextRaw = { ...prevRaw, ...body };
      db.update(bankConnections)
        .set({
          institutionName: pick("institutionName", "institution_name"),
          accountName: pick("accountName", "account_name"),
          accountMask: pick("accountMask", "account_mask"),
          accountType: pick("accountType", "account_type"),
          currencyCode: pick("currencyCode", "currency_code"),
          balance: body.balance !== undefined ? fmt2(body.balance) : (existing.balance as string | null),
          status: body.status !== undefined ? str(body.status) : (existing.status as string | null),
          rawJson: nextRaw,
        })
        .where(eq(bankConnections.sourceId, sourceId))
        .run();
      return getResource(db, "bankConnections", sourceId);
    }

    default:
      // Reject instead of silently writing an ad-hoc businessResources row that nothing reads.
      throw new Error(`Updating ${resource} through the resource API is not supported`);
  }
}

/** Transactional entry point: every statement of the write commits or rolls back together. */
export function deleteTypedResource(db: DatabaseClient, resource: ResourceName, sourceId: string) {
  return inTransaction(db, () => deleteTypedResourceImpl(db, resource, sourceId));
}

function deleteTypedResourceImpl(db: DatabaseClient, resource: ResourceName, sourceId: string) {
  const existing = getResource(db, resource, sourceId) as Record<string, unknown> | undefined;
  const nowFb = fbTimestamp();

  switch (resource) {
    case "clients":
      return db.update(clients).set({ visibilityState: 1, updatedAt: nowFb }).where(eq(clients.sourceId, sourceId)).run();
    case "invoices": {
      const paid = db
        .select({ id: payments.id })
        .from(payments)
        .where(and(eq(payments.invoiceSourceId, sourceId), sql`coalesce(${payments.visibilityState}, 0) <> 1`))
        .get();
      if (paid) throw httpError(409, "This invoice has payments recorded. Delete the payments first, or archive the invoice instead.");
      const res = db
        .update(invoices)
        .set({ visibilityState: 1, status: "deleted", updatedAt: nowFb })
        .where(eq(invoices.sourceId, sourceId))
        .run();
      if (existing?.clientSourceId) recomputeClientBalances(db, String(existing.clientSourceId));
      // The time this invoice billed is unbilled again, so it can go on another invoice.
      const released = db.select().from(timeEntries).where(eq(timeEntries.invoiceSourceId, sourceId)).all();
      const releasedProjects = new Set<string>();
      for (const te of released) {
        const raw = isRecord(te.rawJson) ? { ...te.rawJson, billed: false } : { billed: false };
        db.update(timeEntries).set({ billed: false, invoiceSourceId: null, rawJson: raw }).where(eq(timeEntries.sourceId, te.sourceId)).run();
        if (te.projectSourceId) releasedProjects.add(te.projectSourceId);
      }
      for (const pid of releasedProjects) recomputeProjectTotals(db, pid);
      return res;
    }
    case "estimates":
      return db
        .update(estimates)
        .set({ visibilityState: 1, status: "deleted", updatedAt: nowFb })
        .where(eq(estimates.sourceId, sourceId))
        .run();
    case "payments": {
      const res = db.update(payments).set({ visibilityState: 1, updatedAt: nowFb }).where(eq(payments.sourceId, sourceId)).run();
      if (existing?.creditNoteSourceId) recomputeCreditNoteBalance(db, String(existing.creditNoteSourceId));
      if (existing?.invoiceSourceId) recomputeInvoiceBalances(db, String(existing.invoiceSourceId));
      else if (existing?.clientSourceId) recomputeClientBalances(db, String(existing.clientSourceId));
      return res;
    }
    case "expenses":
      return db.update(expenses).set({ visibilityState: 1, updatedAt: nowFb }).where(eq(expenses.sourceId, sourceId)).run();
    case "expenseCategories":
      return db.update(expenseCategories).set({ visibilityState: 1, updatedAt: nowFb }).where(eq(expenseCategories.sourceId, sourceId)).run();
    case "items":
      return db.update(items).set({ visibilityState: 1, updatedAt: nowFb }).where(eq(items.sourceId, sourceId)).run();
    case "taxes":
      return db.delete(taxes).where(eq(taxes.sourceId, sourceId)).run();
    case "projects":
      return db.update(projects).set({ active: false, updatedAt: nowFb }).where(eq(projects.sourceId, sourceId)).run();
    case "services":
      return db.update(services).set({ visibilityState: 1 }).where(eq(services.sourceId, sourceId)).run();
    case "tasks":
      return db.update(tasks).set({ visibilityState: 1 }).where(eq(tasks.sourceId, sourceId)).run();
    case "timeEntries": {
      const res = db.delete(timeEntries).where(eq(timeEntries.sourceId, sourceId)).run();
      if (existing?.projectSourceId) recomputeProjectTotals(db, String(existing.projectSourceId));
      return res;
    }
    case "bills":
      return db.update(bills).set({ visibilityState: 1 }).where(eq(bills.sourceId, sourceId)).run();
    case "billPayments":
      return db.update(billPayments).set({ visibilityState: 1 }).where(eq(billPayments.sourceId, sourceId)).run();
    case "billVendors":
      return db.update(billVendors).set({ visibilityState: 1 }).where(eq(billVendors.sourceId, sourceId)).run();
    case "creditNotes": {
      const res = db.update(creditNotes).set({ visibilityState: 1 }).where(eq(creditNotes.sourceId, sourceId)).run();
      if (existing?.clientSourceId) recomputeClientBalances(db, String(existing.clientSourceId));
      return res;
    }
    case "otherIncome":
    case "otherIncomes":
      return db.update(otherIncomes).set({ visibilityState: 1, updatedAt: nowFb }).where(eq(otherIncomes.sourceId, sourceId)).run();
    case "checkoutLinks":
      return db.update(checkoutLinks).set({ visibilityState: 1, active: false }).where(eq(checkoutLinks.sourceId, sourceId)).run();
    case "invoiceProfiles":
    case "recurringProfiles":
      return db.update(recurringProfiles).set({ visibilityState: 1, updatedAt: nowFb }).where(eq(recurringProfiles.sourceId, sourceId)).run();
    case "retainers":
      return db.update(retainers).set({ visibilityState: 1, updatedAt: nowFb }).where(eq(retainers.sourceId, sourceId)).run();
    case "manualJournalEntries":
      return db.update(manualJournalEntries).set({ visibilityState: 1 }).where(eq(manualJournalEntries.sourceId, sourceId)).run();
    default:
      return db
        .update(businessResources)
        .set({ status: "deleted", visibilityState: 1, updatedAt: nowFb })
        .where(and(eq(businessResources.endpointId, resource), eq(businessResources.sourceId, sourceId)))
        .run();
  }
}

// ----------------------------------------------------------------------------
// Real Workflow Actions (executeResourceAction)
// ----------------------------------------------------------------------------

/**
 * Runs a resource action. Every action except the ones that send email runs in a
 * single database transaction, so a failure part-way leaves nothing half-written.
 */
export async function executeResourceAction(
  db: DatabaseClient,
  resource: ResourceName,
  sourceId: string,
  action: string,
  body: Body = {},
  options: ResourceWriteOptions = {},
) {
  if (action === "send_by_email" || action === "share_link") {
    return executeAsyncResourceAction(db, resource, sourceId, action, body, options);
  }
  return inTransaction(db, () => executeSyncResourceAction(db, resource, sourceId, action, body, options));
}

async function executeAsyncResourceAction(
  db: DatabaseClient,
  resource: ResourceName,
  sourceId: string,
  action: string,
  body: Body = {},
  options: ResourceWriteOptions = {},
) {
  const actor = options.actor ?? null;
  const nowFb = fbTimestamp();
  const nowIso = new Date().toISOString();
  const bizInfoForAction = loadReportBusinessInfo(db);
  const today = businessToday(bizInfoForAction);
  const baseCurrency = bizInfoForAction.baseCurrency;

  switch (action) {
    case "send_by_email": {
      const entityType =
        resource === "invoices"
          ? "invoice"
          : resource === "estimates"
            ? "estimate"
            : resource === "creditNotes"
              ? "credit_note"
              : "general";
      const sentRecord = await sendEmail(db, {
        entityType,
        entitySourceId: sourceId,
        clientSourceId: str(body.clientSourceId),
        toEmail: str(body.toEmail ?? body.to ?? body.email),
        ccEmail: str(body.ccEmail ?? body.cc),
        subject: str(body.subject),
        body: str(body.body ?? body.message),
        attachPdf: Boolean(body.attachPdf ?? true),
      });

      if (resource === "invoices") {
        const inv = db.select().from(invoices).where(eq(invoices.sourceId, sourceId)).get();
        if (inv) {
          const raw = isRecord(inv.rawJson) ? { ...inv.rawJson } : {};
          if (inv.status === "draft" || inv.v3Status === "draft" || Number(raw.status) === 1) {
            raw.status = 2;
            raw.display_status = "sent";
            raw.sentid = 1;
            db.update(invoices)
              .set({
                displayStatus: "sent",
                sentId: "1",
                status: "sent",
                v3Status: "sent",
                rawJson: raw,
              })
              .where(eq(invoices.sourceId, sourceId))
              .run();
          }
          const updated = recomputeInvoiceBalances(db, sourceId);
          return { ok: true, data: updated, email: sentRecord };
        }
      } else if (resource === "estimates") {
        const est = db.select().from(estimates).where(eq(estimates.sourceId, sourceId)).get();
        if (est) {
          const raw = isRecord(est.rawJson) ? { ...est.rawJson } : {};
          const logs = Array.isArray(est.auditLogsJson) ? [...est.auditLogsJson] : [];
          logs.push({
            id: logs.length + 1,
            estimateid: Number(sourceId) || sourceId,
            event: "Sent",
            status: 2,
            display_status: "sent",
            created_at: nowFb,
            ...auditStamp(actor, nowIso),
          });
          raw.status = 2;
          raw.display_status = "sent";
          raw.ui_status = "sent";
          raw.audit_logs = logs;
          db.update(estimates)
            .set({
              status: "sent",
              displayStatus: "sent",
              uiStatus: "sent",
              v3Status: "sent",
              auditLogsJson: logs,
              updatedAt: nowFb,
              rawJson: raw,
            })
            .where(eq(estimates.sourceId, sourceId))
            .run();
          return { ok: true, data: getResource(db, "estimates", sourceId), email: sentRecord };
        }
      }

      return { ok: true, data: getResource(db, resource, sourceId), email: sentRecord };
    }

    case "share_link": {
      if (resource === "invoices") {
        const inv = db.select().from(invoices).where(eq(invoices.sourceId, sourceId)).get();
        if (inv && (inv.status === "draft" || inv.v3Status === "draft")) {
          await executeResourceAction(db, "invoices", sourceId, "mark_sent", body, options);
        }
      }
      return {
        ok: true,
        share_url: `#/${resource === "invoices" ? "invoices" : resource}/${sourceId}`,
        data: getResource(db, resource, sourceId),
      };
    }

    default:
      return { ok: false, error: `Unknown action ${action}` };
  }
}

/** Payments are in the invoice's currency: balances add them up without converting. */
function assertPaymentCurrency(invoiceCurrency: string, paymentCurrency: string) {
  if (invoiceCurrency.toUpperCase() !== paymentCurrency.toUpperCase()) {
    throw httpError(400, `The invoice is in ${invoiceCurrency.toUpperCase()}: record the payment in ${invoiceCurrency.toUpperCase()}, not ${paymentCurrency.toUpperCase()}`);
  }
}

function executeSyncResourceAction(
  db: DatabaseClient,
  resource: ResourceName,
  sourceId: string,
  action: string,
  body: Body = {},
  options: ResourceWriteOptions = {},
) {
  const actor = options.actor ?? null;
  const nowFb = fbTimestamp();
  const nowIso = new Date().toISOString();
  const bizInfoForAction = loadReportBusinessInfo(db);
  const today = businessToday(bizInfoForAction);
  const baseCurrency = bizInfoForAction.baseCurrency;

  switch (action) {
    case "mark_sent": {
      if (resource === "invoices") {
        const inv = db.select().from(invoices).where(eq(invoices.sourceId, sourceId)).get();
        if (!inv) return { ok: false, error: "Invoice not found" };
        const raw = isRecord(inv.rawJson) ? { ...inv.rawJson } : {};
        raw.status = 2;
        raw.display_status = "sent";
        raw.sentid = 1;
        db.update(invoices)
          .set({
            displayStatus: "sent",
            sentId: "1",
            status: "sent",
            v3Status: "sent",
            updatedAt: nowFb,
            rawJson: raw,
          })
          .where(eq(invoices.sourceId, sourceId))
          .run();
        const updated = recomputeInvoiceBalances(db, sourceId);
        return { ok: true, data: updated };
      }
      if (resource === "estimates") {
        const est = db.select().from(estimates).where(eq(estimates.sourceId, sourceId)).get();
        if (!est) return { ok: false, error: "Estimate not found" };
        const raw = isRecord(est.rawJson) ? { ...est.rawJson } : {};
        const logs = Array.isArray(est.auditLogsJson) ? [...est.auditLogsJson] : [];
        logs.push({
          id: logs.length + 1,
          estimateid: Number(sourceId) || sourceId,
          event: "Sent",
          status: 2,
          display_status: "sent",
          created_at: nowFb,
          ...auditStamp(actor, nowIso),
        });
        raw.status = 2;
        raw.display_status = "sent";
        raw.ui_status = "sent";
        raw.audit_logs = logs;
        db.update(estimates)
          .set({
            status: "sent",
            displayStatus: "sent",
            uiStatus: "sent",
            v3Status: "sent",
            auditLogsJson: logs,
            updatedAt: nowFb,
            rawJson: raw,
          })
          .where(eq(estimates.sourceId, sourceId))
          .run();
        return { ok: true, data: getResource(db, "estimates", sourceId) };
      }
      return { ok: true, data: getResource(db, resource, sourceId) };
    }

    case "accept":
    case "decline": {
      const est = db.select().from(estimates).where(eq(estimates.sourceId, sourceId)).get();
      if (!est) return { ok: false, error: "Estimate not found" };
      const isAccept = action === "accept";
      const nextUiStatus = isAccept ? "accepted" : "declined";
      const nextStatusInt = isAccept ? 5 : 4;
      const raw = isRecord(est.rawJson) ? { ...est.rawJson } : {};
      // Staff accepting in the app records a staff action on the client's behalf, never a client signature.
      const onBehalfOfClient = isAccept && body.onBehalfOfClient === true;
      if (onBehalfOfClient) {
        raw.acceptedOnBehalfOfClient = {
          actorUserId: actor?.userSourceId ?? null,
          actorName: actor?.name ?? str(body.actorName),
          acceptedAt: nowIso,
        };
      }
      const logs = Array.isArray(est.auditLogsJson) ? [...est.auditLogsJson] : [];
      logs.push({
        id: logs.length + 1,
        estimateid: Number(sourceId) || sourceId,
        event: isAccept ? (onBehalfOfClient ? "Accepted on behalf of client" : "Accepted") : "Declined",
        status: nextStatusInt,
        display_status: isAccept ? "sent" : "declined",
        accepted: isAccept,
        onBehalfOfClient,
        created_at: nowFb,
        ...auditStamp(actor, nowIso),
      });
      raw.status = nextStatusInt;
      raw.ui_status = nextUiStatus;
      raw.accepted = isAccept;
      raw.audit_logs = logs;

      db.update(estimates)
        .set({
          accepted: isAccept,
          uiStatus: nextUiStatus,
          v3Status: nextUiStatus,
          status: nextUiStatus,
          displayStatus: isAccept ? "sent" : "declined",
          auditLogsJson: logs,
          updatedAt: nowFb,
          rawJson: raw,
        })
        .where(eq(estimates.sourceId, sourceId))
        .run();

      return { ok: true, data: getResource(db, "estimates", sourceId) };
    }

    case "convert_to_invoice": {
      const est = getResource(db, "estimates", sourceId) as ReturnType<typeof formatEstimateRow> | undefined;
      if (!est) return { ok: false, error: "Estimate not found" };

      const newInvoice = createTypedResource(db, "invoices", {
        clientSourceId: est.clientSourceId,
        currencyCode: est.currencyCode,
        description: est.description,
        notes: est.notes,
        terms: est.terms,
        poNumber: est.poNumber,
        discountValue: est.discountValue,
        estimateSourceId: est.sourceId,
        presentation: est.presentationJson,
        lines: est.lines.map((l) => ({
          name: l.name,
          description: l.description,
          qty: l.quantity,
          unitCost: l.unitCostAmount,
          taxName1: l.taxName1,
          taxRate1: l.taxRate1,
          taxName2: l.taxName2,
          taxRate2: l.taxRate2,
          compoundedTax: l.compoundedTax,
        })),
      }, options) as Record<string, unknown>;

      const raw = isRecord(est.rawJson) ? { ...est.rawJson } : {};
      const existingInvLinks = Array.isArray(est.invoiceIdsJson) ? [...est.invoiceIdsJson] : [];
      existingInvLinks.push({
        invoiceid: Number(newInvoice.sourceId) || newInvoice.sourceId,
        status: 1,
        vis_state: 0,
      });
      const logs = Array.isArray(est.auditLogsJson) ? [...est.auditLogsJson] : [];
      logs.push({
        id: logs.length + 1,
        estimateid: Number(sourceId) || sourceId,
        event: "Invoiced",
        status: 6,
        display_status: "sent",
        accepted: Boolean(est.accepted),
        invoiced: true,
        created_at: nowFb,
        ...auditStamp(actor, nowIso),
      });

      raw.status = 6;
      raw.ui_status = "invoiced";
      raw.invoiced = true;
      raw.invoices = existingInvLinks;
      raw.audit_logs = logs;

      db.update(estimates)
        .set({
          invoiced: true,
          uiStatus: "invoiced",
          v3Status: "invoiced",
          status: "6",
          invoiceIdsJson: existingInvLinks,
          auditLogsJson: logs,
          updatedAt: nowFb,
          rawJson: raw,
        })
        .where(eq(estimates.sourceId, sourceId))
        .run();

      return {
        ok: true,
        data: newInvoice,
        invoiceSourceId: String(newInvoice.sourceId),
        estimate: getResource(db, "estimates", sourceId),
      };
    }

    case "duplicate": {
      const orig = getResource(db, resource, sourceId) as Record<string, unknown> | undefined;
      if (!orig) return { ok: false, error: `${resource} not found` };

      if (resource === "invoices") {
        const lines = Array.isArray(orig.lines) ? orig.lines : [];
        const dup = createTypedResource(db, "invoices", {
          clientSourceId: orig.clientSourceId,
          currencyCode: orig.currencyCode,
          description: orig.description,
          notes: orig.notes,
          terms: orig.terms,
          poNumber: orig.poNumber,
          discountValue: orig.discountValue,
          createDate: today,
          dueDate: today,
          status: "draft",
          lines: lines.map((l: Record<string, unknown>) => ({
            name: l.name,
            description: l.description,
            qty: l.quantity ?? l.qty ?? 1,
            unitCost: l.unitCostAmount ?? l.unitCost ?? 0,
            taxName1: l.taxName1,
            taxRate1: l.taxRate1,
            taxName2: l.taxName2,
            taxRate2: l.taxRate2,
            compoundedTax: l.compoundedTax,
          })),
        }) as Record<string, unknown>;
        return { ok: true, data: dup, sourceId: String(dup.sourceId) };
      }

      if (resource === "estimates") {
        const lines = Array.isArray(orig.lines) ? orig.lines : [];
        const dup = createTypedResource(db, "estimates", {
          clientSourceId: orig.clientSourceId,
          currencyCode: orig.currencyCode,
          description: orig.description,
          notes: orig.notes,
          terms: orig.terms,
          poNumber: orig.poNumber,
          discountValue: orig.discountValue,
          createDate: today,
          status: "draft",
          uiStatus: "draft",
          lines: lines.map((l: Record<string, unknown>) => ({
            name: l.name,
            description: l.description,
            qty: l.quantity ?? l.qty ?? 1,
            unitCost: l.unitCostAmount ?? l.unitCost ?? 0,
            taxName1: l.taxName1,
            taxRate1: l.taxRate1,
            taxName2: l.taxName2,
            taxRate2: l.taxRate2,
            compoundedTax: l.compoundedTax,
          })),
        }) as Record<string, unknown>;
        return { ok: true, data: dup, sourceId: String(dup.sourceId) };
      }

      if (resource === "expenses") {
        const dup = createTypedResource(db, "expenses", {
          vendor: orig.vendor,
          notes: orig.notes,
          categorySourceId: orig.categorySourceId,
          clientSourceId: orig.clientSourceId,
          projectSourceId: orig.projectSourceId,
          currencyCode: orig.currencyCode,
          amount: orig.amount,
          date: today,
          billable: orig.billable,
        }) as Record<string, unknown>;
        return { ok: true, data: dup, sourceId: String(dup.sourceId) };
      }

      const copyBody = { ...orig };
      delete copyBody.id;
      delete copyBody.sourceId;
      const dup = createTypedResource(db, resource, copyBody) as Record<string, unknown>;
      return { ok: true, data: dup, sourceId: String(dup?.sourceId ?? "") };
    }

    case "archive":
    case "restore":
    case "undelete": {
      const targetVis = action === "archive" ? 2 : 0;
      const existing = getResource(db, resource, sourceId) as Record<string, unknown> | undefined;
      if (!existing) return { ok: false, error: "Record not found" };

      if (resource === "projects") {
        updateTypedResource(db, "projects", sourceId, { active: targetVis === 0 });
      } else {
        const raw = isRecord(existing.rawJson) ? { ...existing.rawJson } : {};
        raw.vis_state = targetVis;
        raw.ext_archive = targetVis === 2 ? 1 : 0;

        if (resource === "invoices") {
          const restoredStatus =
            targetVis === 0 && existing.status === "deleted"
              ? (existing.v3Status as string) || "sent"
              : (existing.status as string);
          db.update(invoices)
            .set({ visibilityState: targetVis, status: restoredStatus, updatedAt: nowFb, rawJson: raw })
            .where(eq(invoices.sourceId, sourceId))
            .run();
          if (existing.clientSourceId) recomputeClientBalances(db, String(existing.clientSourceId));
        } else if (resource === "estimates") {
          const restoredStatus =
            targetVis === 0 && existing.status === "deleted"
              ? (existing.uiStatus as string) || "draft"
              : (existing.status as string);
          db.update(estimates)
            .set({ visibilityState: targetVis, status: restoredStatus, updatedAt: nowFb, rawJson: raw })
            .where(eq(estimates.sourceId, sourceId))
            .run();
        } else {
          updateTypedResource(db, resource, sourceId, { visibilityState: targetVis });
        }
      }

      return { ok: true, data: getResource(db, resource, sourceId) };
    }

    case "apply_credit": {
      const invoiceSourceId =
        resource === "invoices" ? sourceId : str(body.invoiceSourceId ?? body.invoiceid);
      if (!invoiceSourceId) return { ok: false, error: "invoiceSourceId is required to apply credit" };

      const inv = db.select().from(invoices).where(eq(invoices.sourceId, invoiceSourceId)).get();
      if (!inv) return { ok: false, error: "Invoice not found" };

      let creditNoteSourceId =
        resource === "creditNotes" ? sourceId : str(body.creditNoteSourceId ?? body.creditid);

      if (!creditNoteSourceId && inv.clientSourceId) {
        const availableCredit = db
          .select()
          .from(creditNotes)
          .where(and(eq(creditNotes.clientSourceId, inv.clientSourceId), sql`${creditNotes.visibilityState} IS NOT 1`))
          .all()
          .find((cn) => num(cn.remainingAmount ?? cn.amount) > 0);
        creditNoteSourceId = availableCredit?.sourceId ?? null;
      }

      if (!creditNoteSourceId) return { ok: false, error: "No available credit note found" };
      const cn = db.select().from(creditNotes).where(eq(creditNotes.sourceId, creditNoteSourceId)).get();
      if (!cn) return { ok: false, error: "Credit note not found" };

      const maxCredit = num(cn.remainingAmount ?? cn.amount);
      const maxInvoice = num(inv.outstanding);
      const requested = body.amount !== undefined ? num(body.amount) : Math.min(maxCredit, maxInvoice);
      const applyAmount = round2(Math.min(requested, maxCredit, maxInvoice));

      if (applyAmount <= 0) {
        return { ok: false, error: "No remaining credit or invoice balance to apply" };
      }

      const payment = createTypedResource(db, "payments", {
        invoiceSourceId: inv.sourceId,
        clientSourceId: inv.clientSourceId ?? cn.clientSourceId,
        creditNoteSourceId: cn.sourceId,
        fromCredit: true,
        type: "Credit",
        amount: fmt2(applyAmount),
        currencyCode: inv.currencyCode || cn.currencyCode || baseCurrency,
        date: today,
        note: `Applied Credit Note #${cn.creditNumber || cn.sourceId}`,
      });

      return {
        ok: true,
        data: getResource(db, "invoices", inv.sourceId),
        creditNote: getResource(db, "creditNotes", cn.sourceId),
        payment,
      };
    }

    case "start_timer": {
      const existing = sourceId !== "new" ? db.select().from(timeEntries).where(eq(timeEntries.sourceId, sourceId)).get() : undefined;
      if (existing) {
        const raw = isRecord(existing.rawJson) ? { ...existing.rawJson } : {};
        raw.is_logged = false;
        raw.started_at = nowIso;
        raw.timer = { id: Number(sourceId) || 1, is_running: true };
        db.update(timeEntries)
          .set({
            isLogged: false,
            activeTimer: true,
            startedAt: nowIso,
            rawJson: raw,
          })
          .where(eq(timeEntries.sourceId, sourceId))
          .run();
        return { ok: true, data: getResource(db, "timeEntries", sourceId) };
      }
      const created = createTypedResource(db, "timeEntries", {
        ...body,
        duration: 0,
        isLogged: false,
        activeTimer: true,
        startedAt: nowIso,
      });
      return { ok: true, data: created };
    }

    case "stop_timer": {
      let te = db.select().from(timeEntries).where(eq(timeEntries.sourceId, sourceId)).get();
      if (!te) {
        te = db
          .select()
          .from(timeEntries)
          .all()
          .find((t) => t.activeTimer && !t.isLogged);
      }
      if (!te) return { ok: false, error: "Active timer not found" };

      const startedMs = te.startedAt ? Date.parse(te.startedAt) : Date.now() - 60_000;
      const elapsed =
        body.duration !== undefined
          ? Math.round(num(body.duration))
          : Math.max(60, Math.round((Date.now() - startedMs) / 1000));
      const nextDuration = (te.duration && te.duration > 0 ? te.duration : 0) + elapsed;

      const raw = isRecord(te.rawJson) ? { ...te.rawJson } : {};
      raw.is_logged = true;
      raw.duration = nextDuration;
      raw.timer = null;

      db.update(timeEntries)
        .set({
          duration: nextDuration,
          isLogged: true,
          activeTimer: false,
          note: body.note !== undefined ? str(body.note) : te.note,
          rawJson: raw,
        })
        .where(eq(timeEntries.sourceId, te.sourceId))
        .run();

      if (te.projectSourceId) recomputeProjectTotals(db, te.projectSourceId);
      return { ok: true, data: getResource(db, "timeEntries", te.sourceId) };
    }

    case "mark_billed": {
      const targetIds = Array.isArray(body.timeEntryIds ?? body.sourceIds)
        ? ((body.timeEntryIds ?? body.sourceIds) as unknown[]).map(String)
        : [sourceId];
      const touchedProjects = new Set<string>();

      for (const id of targetIds) {
        const te = db.select().from(timeEntries).where(eq(timeEntries.sourceId, id)).get();
        if (!te) continue;
        const raw = isRecord(te.rawJson) ? { ...te.rawJson, billed: true } : { billed: true };
        db.update(timeEntries)
          .set({ billed: true, rawJson: raw })
          .where(eq(timeEntries.sourceId, id))
          .run();
        if (te.projectSourceId) touchedProjects.add(te.projectSourceId);
      }
      for (const pid of touchedProjects) recomputeProjectTotals(db, pid);
      return { ok: true, data: getResource(db, "timeEntries", sourceId) };
    }

    case "generate_invoice": {
      const targetIds = Array.isArray(body.timeEntryIds ?? body.sourceIds)
        ? ((body.timeEntryIds ?? body.sourceIds) as unknown[]).map(String)
        : sourceId && sourceId !== "all" && sourceId !== "new"
          ? [sourceId]
          : [];

      const allTe = db.select().from(timeEntries).all();
      // Only time that can be billed: not billed already (never twice), billable, logged (not a
      // running timer) and not deleted. This applies to explicit ids too.
      const billable = (t: (typeof allTe)[number]) =>
        !t.billed && t.billable !== false && !t.activeTimer && num(t.duration) > 0;
      const selectedEntries =
        targetIds.length > 0
          ? allTe.filter((t) => targetIds.includes(t.sourceId) && billable(t))
          : allTe.filter(
              (t) =>
                billable(t) &&
                (!body.clientSourceId || t.clientSourceId === String(body.clientSourceId)) &&
                (!body.projectSourceId || t.projectSourceId === String(body.projectSourceId)),
            );

      if (selectedEntries.length === 0) {
        return { ok: false, error: "No unbilled time entries selected to generate invoice" };
      }

      const firstTe = selectedEntries[0];
      const proj = firstTe.projectSourceId
        ? db.select().from(projects).where(eq(projects.sourceId, firstTe.projectSourceId)).get()
        : undefined;
      const clientSourceId =
        str(body.clientSourceId) ?? firstTe.clientSourceId ?? proj?.clientSourceId ?? null;

      // Rate per entry: explicit body.rate, then the service, project or task rate, then the
      // business default hourly rate. Never invent a rate.
      const bizInfo = loadReportBusinessInfo(db);
      const explicitRate = num(body.rate);
      const rateFor = (te: (typeof selectedEntries)[number]): number => {
        if (explicitRate > 0) return explicitRate;
        if (te.serviceSourceId) {
          const r = db.select().from(serviceRates).where(eq(serviceRates.serviceSourceId, te.serviceSourceId)).get();
          if (num(r?.amount) > 0) return num(r?.amount);
        }
        const p = te.projectSourceId
          ? te.projectSourceId === proj?.sourceId
            ? proj
            : db.select().from(projects).where(eq(projects.sourceId, te.projectSourceId)).get()
          : undefined;
        if (num(p?.rateAmount) > 0) return num(p?.rateAmount);
        if (te.taskSourceId) {
          const t = db.select().from(tasks).where(eq(tasks.sourceId, te.taskSourceId)).get();
          if (num(t?.rateAmount) > 0) return num(t?.rateAmount);
        }
        return bizInfo.defaultHourlyRate ?? 0;
      };
      const unrated = selectedEntries.filter((te) => rateFor(te) <= 0);
      if (unrated.length > 0) {
        return {
          ok: false,
          error: `No hourly rate is set for ${unrated.length} time ${unrated.length === 1 ? "entry" : "entries"}. Set a rate on the service, project or task, or a default hourly rate in Settings.`,
        };
      }
      const lines = selectedEntries.map((te) => {
        const hours = round2(Math.max(0.01, Number(te.duration ?? 0) / 3600));
        return {
          name: proj?.title || "Time Tracking Services",
          description: te.note || `Logged time (${hours} hrs)`,
          qty: hours,
          unitCost: rateFor(te),
          modernTimeEntries: [te.sourceId],
        };
      });

      const newInvoice = createTypedResource(db, "invoices", {
        clientSourceId,
        currencyCode: str(body.currencyCode) ?? bizInfo.baseCurrency,
        createDate: today,
        dueDate: today,
        status: "draft",
        lines,
      }) as Record<string, unknown>;

      for (const te of selectedEntries) {
        const raw = isRecord(te.rawJson) ? { ...te.rawJson, billed: true } : { billed: true };
        db.update(timeEntries)
          .set({ billed: true, invoiceSourceId: String(newInvoice.sourceId), rawJson: raw })
          .where(eq(timeEntries.sourceId, te.sourceId))
          .run();
        if (te.projectSourceId) recomputeProjectTotals(db, te.projectSourceId);
      }

      return {
        ok: true,
        data: newInvoice,
        invoiceSourceId: String(newInvoice.sourceId),
      };
    }

    case "resolve_duplicate": {
      const exp = db.select().from(expenses).where(eq(expenses.sourceId, sourceId)).get();
      if (!exp) return { ok: false, error: "Expense not found" };
      const shouldArchive = Boolean(body.archive ?? body.resolution === "archive");
      const raw: Record<string, unknown> = isRecord(exp.rawJson) ? { ...exp.rawJson, isduplicate: false } : { isduplicate: false };
      if (shouldArchive) {
        raw.vis_state = 2;
      }
      db.update(expenses)
        .set({
          isDuplicate: false,
          visibilityState: shouldArchive ? 2 : (exp.visibilityState ?? 0),
          updatedAt: nowFb,
          rawJson: raw,
        })
        .where(eq(expenses.sourceId, sourceId))
        .run();

      return { ok: true, data: getResource(db, "expenses", sourceId) };
    }

    default:
      return {
        ok: true,
        data: getResource(db, resource, sourceId),
        message: `Executed ${resource}.${action}`,
      };
  }
}
