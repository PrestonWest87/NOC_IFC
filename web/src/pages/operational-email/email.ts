import { useQuery } from "@tanstack/react-query";
import api from "../../utils/api";

export type TemplateField = {
  key: string; label: string; required: boolean; max_length: number;
  options?: string[]; multiline?: boolean; visible?: boolean; input_type?: string; picker_type?: string;
};
export type EmailTemplate = {
  key: string;
  label: string;
  description: string;
  fields: TemplateField[];
  allows_bcc: boolean;
  allows_cc: boolean;
  allows_attachments: boolean;
  default_subject: string;
  default_body: string;
  default_to: string;
  default_cc: string;
  default_bcc: string;
  /** Server routing rule; see OperationalEmailRouting in the API. */
  routing: "manual" | "to_only" | "onpage_directory" | "company_contacts" | "fiber_outage" | "fiber_follow_up" | "maintenance_follow_up";
  /** BCC recipients see only circuits of their own Fiber-contact company. */
  circuit_scoped_bcc: boolean;
};
/** `GET /operational-email/templates`. */
export type TemplateCatalog = {
  templates: EmailTemplate[];
  sender_address: string;
  smtp_enabled: boolean;
  timezone_abbreviation: string;
  latest_shift_analysis: string;
  latest_shift_analysis_time: string | null;
};
export type EmailAttachment = { filename: string; content_type: string; content_base64: string; size_bytes?: number };
export type EmailSignature = {
  id: number; name: string; content: string; is_active: boolean; is_default: boolean;
  created_at?: string | null; updated_at?: string | null;
};
export type ContactOption = { key: string; label: string; email: string };
export type ReferenceData = {
  fiber_contacts: { id: number; name: string; company: string; email: string; phone?: string | null }[];
  onpage_contacts: { id: number; department: string; email: string }[];
  network_orders: {
    id: number; a_location: string; z_location: string; circuit_network_order_id: string; company: string;
    associated_circuit_network_order_ids: string[];
  }[];
};
/** A successfully sent notice that a follow-up links to (`/maintenance-notices`, `/fiber-outages`); grouped sources span several companies. */
export type SourceNotice = {
  id: number; grouped: boolean; company_count: number; companies: string[]; template_key: string; subject: string;
  to: string[]; cc: string[]; bcc: string[]; fields: Record<string, string>; sent_at: string | null;
};
export type ScheduledEmail = {
  id: number; template_key: string; bcc_copy_only: boolean; subject: string; to: string[];
  schedule_type: "once" | "daily" | "weekly"; recurrence_time: string | null; recurrence_weekday: number | null;
  next_run_at: string | null; status: string; last_error: string | null; signature_name: string | null; group_company: string | null;
};
export type DeliveryRow = {
  id: number; template_key: string; bcc_copy_only: boolean; status: string; to: string[]; subject: string;
  attempted_at: string | null; sent_at: string | null; error_message: string | null;
};
export type DeliveryDetail = DeliveryRow & {
  smtp_provider: string; sender_address: string | null; signature_name: string | null; group_company: string | null;
  cc: string[]; bcc: string[]; body: string; attachment_names: string[];
};

export const TEMPLATES_KEY = ["operational-email-templates"];
export const SIGNATURES_KEY = ["operational-email-signatures"];
export const SCHEDULED_KEY = ["operational-email-scheduled"];
export const HISTORY_KEY = ["operational-email-history"];
export const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

/** The template catalog; the Morning Report refreshes it every minute so its shift analysis stays current. */
export function useTemplates(live = false) {
  return useQuery({
    queryKey: TEMPLATES_KEY,
    queryFn: () => api.get<TemplateCatalog>("/operational-email/templates").then(response => response.data),
    refetchInterval: live ? 60000 : false,
  });
}

/** Signatures: administrators read the management list (including inactive ones), others the active list. */
export function useSignatures(canManage: boolean) {
  return useQuery({
    queryKey: [...SIGNATURES_KEY, canManage],
    queryFn: () => api.get<EmailSignature[]>(`/operational-email/signatures${canManage ? "/manage" : ""}`).then(response => response.data),
  });
}

export const templateLabel = (templates: EmailTemplate[] | undefined, key: string) => templates?.find(template => template.key === key)?.label ?? key;

/** `MM/DD/YY HH:MM AM/PM` for a `YYYY-MM-DDTHH:MM` picker value; other text is returned unchanged. */
export function formatMessageDateTime(value: string): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})$/.exec(value);
  if (!match) return value;
  const [, year, month, day, rawHour, minute] = match;
  const hour = Number(rawHour);
  if (hour > 23 || Number(minute) > 59) return value;
  return `${month}/${day}/${year.slice(-2)} ${String(hour % 12 || 12).padStart(2, "0")}:${minute} ${hour < 12 ? "AM" : "PM"}`;
}

export function isDateTimePicker(field: TemplateField): boolean {
  return field.input_type === "datetime-local" || field.picker_type === "datetime-local";
}

/** Convert saved local timestamps (including legacy display strings) to datetime-local input values. */
export function dateTimePickerValue(value: string): string {
  const local = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(?::\d{2}(?:\.\d+)?)?(?:\s+(?:CT|CST|CDT))?$/i.exec(value.trim());
  if (local) return `${local[1]}T${local[2]}`;
  const formatted = /^(\d{2})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}) (AM|PM)$/i.exec(value.trim());
  if (!formatted) return value;
  const [, month, day, shortYear, rawHour, minute, period] = formatted;
  const shortYearNumber = Number(shortYear);
  const year = shortYearNumber + (shortYearNumber < 69 ? 2000 : 1900);
  const hour = Number(rawHour) % 12 + (period.toUpperCase() === "PM" ? 12 : 0);
  return `${year}-${month}-${day}T${String(hour).padStart(2, "0")}:${minute}`;
}

/** Fill `{{field}}` placeholders, formatting picker timestamps for the message. */
export function renderTemplate(text: string, fields: Record<string, string>): string {
  return String(text || "").replace(/\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}/g, (_match, key: string) => formatMessageDateTime(fields[key] || ""));
}

export function fiberMaintenanceDetails(fields: Record<string, string>): string {
  const circuitDetails = fiberCircuitDetails(fields);
  const details = [
    ["Network Orders/Circuit IDs and A/Z locations", circuitDetails],
    ["MOP Type", fields.mop_type],
  ].flatMap(([label, value]) => value?.trim() ? [`${label}: ${value.trim()}`] : []);
  return details.length ? `\nFIBER MAINTENANCE DETAILS\n${details.join("\n")}\n` : "";
}

export function fiberCircuitDetails(fields: Record<string, string>): string {
  const networkOrders = String(fields.network_orders || "").trim();
  if (networkOrders.includes(" — A: ")) return networkOrders;
  const split = (value: string) => value.split(/[;\r\n]+/).map(item => item.trim()).filter(Boolean);
  const circuitIds = split(networkOrders);
  const aLocations = split(fields.a_location || "");
  const zLocations = split(fields.z_location || "");
  if (circuitIds.length && circuitIds.length === aLocations.length && circuitIds.length === zLocations.length) {
    return circuitIds.map((id, index) => `${id} — A: ${aLocations[index]} → Z: ${zLocations[index]}`).join("\n");
  }
  return [
    networkOrders && `Network Orders/Circuit IDs: ${networkOrders}`,
    fields.a_location && `A locations: ${fields.a_location}`,
    fields.z_location && `Z locations: ${fields.z_location}`,
  ].filter(Boolean).join("\n");
}

/** `YYYY-MM-DDTHH:MM` Central wall time for a datetime-local input. */
export function chicagoInputValue(date: Date): string {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "America/Chicago", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  }).formatToParts(date);
  const part = (type: string) => parts.find(item => item.type === type)?.value || "00";
  return `${part("year")}-${part("month")}-${part("day")}T${part("hour")}:${part("minute")}`;
}

/** UTC ISO instant for a Central datetime-local value; throws for invalid or nonexistent (DST gap) times. */
export function chicagoInputToIso(value: string): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(value);
  if (!match) throw new Error("Select a valid Central date and time.");
  const wanted = match.slice(1).map(Number);
  let instant = Date.UTC(wanted[0], wanted[1] - 1, wanted[2], wanted[3], wanted[4]);
  const formatter = new Intl.DateTimeFormat("en-US", {
    timeZone: "America/Chicago", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  });
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const parts = formatter.formatToParts(new Date(instant));
    const valueFor = (type: string) => Number(parts.find(item => item.type === type)?.value || 0);
    const shown = Date.UTC(valueFor("year"), valueFor("month") - 1, valueFor("day"), valueFor("hour"), valueFor("minute"));
    const delta = Date.UTC(wanted[0], wanted[1] - 1, wanted[2], wanted[3], wanted[4]) - shown;
    if (delta === 0) break;
    instant += delta;
  }
  const result = new Date(instant);
  if (chicagoInputValue(result) !== value) throw new Error("That Central time does not exist because of a daylight-saving transition.");
  return result.toISOString();
}

export async function fileToAttachment(file: File): Promise<EmailAttachment> {
  if (file.size > 5 * 1024 * 1024) throw new Error(`${file.name} exceeds the 5 MiB per-file limit.`);
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunkSize = 0x8000;
  for (let index = 0; index < bytes.length; index += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunkSize));
  }
  return {
    filename: file.name,
    content_type: file.type || "application/octet-stream",
    content_base64: btoa(binary),
    size_bytes: file.size,
  };
}

/** Trimmed, case-insensitively de-duplicated, non-empty values in first-seen order. */
export function uniqueAddresses(values: string[]): string[] {
  const seen = new Set<string>();
  return values.map(value => value.trim()).filter(value => {
    const key = value.toLocaleLowerCase();
    if (!value || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Add each selected circuit's immediate associations (one hop; associations of those are not followed). */
export function includeImmediateAssociatedNetworkOrderIds(ids: string[], records: ReferenceData["network_orders"]): string[] {
  const byRowId = new Map(records.map(record => [String(record.id), record] as const));
  const byCircuitId = new Map(records.map(record => [record.circuit_network_order_id.trim().toLocaleLowerCase(), String(record.id)] as const));
  const immediateIds = uniqueAddresses(ids).flatMap(id =>
    (byRowId.get(id)?.associated_circuit_network_order_ids || []).flatMap(associatedId => {
      const relatedId = byCircuitId.get(associatedId.trim().toLocaleLowerCase());
      return relatedId ? [relatedId] : [];
    }),
  );
  return uniqueAddresses([...ids, ...immediateIds]);
}

/** Replace the previously auto-added addresses with the next automatic set, keeping anything typed by hand. */
export function mergeSelectedAddresses(current: string, previousAutomatic: string[], nextAutomatic: string[]): string {
  const oldAutomatic = new Set(previousAutomatic.map(value => value.toLocaleLowerCase()));
  const manuallyEntered = String(current || "").split(/[,;]/).map(value => value.trim())
    .filter(value => value && !oldAutomatic.has(value.toLocaleLowerCase()));
  return uniqueAddresses([...manuallyEntered, ...nextAutomatic]).join(", ");
}
