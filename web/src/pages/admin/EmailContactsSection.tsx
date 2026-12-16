import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Download, Plus, Save, Trash2 } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Input } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import { Skeleton, Table, Td, Th } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { downloadCsv } from "../../utils/csv";
import { toast } from "../../utils/toast";
import { CsvImportControl, type CsvImportMode } from "../../components/CsvImportControl";

type FiberContact = { id?: number; name: string; company: string; email: string; phone: string };
type OnpageContact = { id?: number; department: string; email: string };
type ContactsResponse = { fiber?: FiberContact[]; onpage?: OnpageContact[] };
type ImportResult<T> = { rows: T[]; mode: CsvImportMode; total: number; added: number; updated: number };
type Column<T> = { key: keyof T & string; label: string; placeholder?: string; maxLength: number };

const FIBER_COLUMNS: Column<FiberContact>[] = [
  { key: "name", label: "Name", maxLength: 128 },
  { key: "company", label: "Company", maxLength: 200 },
  { key: "email", label: "Email", maxLength: 254 },
  { key: "phone", label: "Phone", placeholder: "Optional", maxLength: 64 },
];
const ONPAGE_COLUMNS: Column<OnpageContact>[] = [
  { key: "department", label: "Department", maxLength: 128 },
  { key: "email", label: "Email", maxLength: 254 },
];

type RowErrors = Partial<Record<string, string>>;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const required = (errors: RowErrors, key: string, value: string | undefined, label: string) => { if (!value?.trim()) errors[key] = `${label} is required.`; };
const checkEmail = (errors: RowErrors, value: string | undefined) => {
  if (!value?.trim()) errors.email = "Email is required.";
  else if (!EMAIL.test(value.trim())) errors.email = "Enter one valid email address.";
};
function checkFiber(row: FiberContact): RowErrors {
  const errors: RowErrors = {};
  required(errors, "name", row.name, "Name");
  required(errors, "company", row.company, "Company");
  checkEmail(errors, row.email);
  return errors;
}
function checkOnpage(row: OnpageContact): RowErrors {
  const errors: RowErrors = {};
  required(errors, "department", row.department, "Department");
  checkEmail(errors, row.email);
  return errors;
}

const normalizeFiber = (rows: FiberContact[]) => rows.map(row => ({ ...row, phone: row.phone || "" }));
const failed = (title: string) => (error: unknown) => toast({ tone: "danger", title, message: getApiErrorMessage(error) });

/** Fiber company contacts and ONPAGE department directory. Everyone with the tab can read and export; administrators edit and import. */
export function EmailContactsSection({ canManage }: { canManage: boolean }) {
  const contactsQuery = useQuery({
    queryKey: ["settings-email-contacts"],
    queryFn: () => api.get<ContactsResponse>("/settings/email-contacts").then(response => response.data),
  });

  return (
    <div className="grid gap-5">
      <SectionHeader title="Email contacts" description="The Fiber company contact list and ONPAGE department directory used by Operational Email." />
      {!canManage && <Notice>Read-only. An administrator edits and imports these directories.</Notice>}
      {contactsQuery.isLoading && <Skeleton className="h-64" />}
      {contactsQuery.isError && <Notice tone="danger">{getApiErrorMessage(contactsQuery.error, "Email contacts could not be loaded.")}</Notice>}
      {contactsQuery.data && (
        // Keyed by the response so the editable copies reset whenever the server data changes.
        <Directories key={contactsQuery.dataUpdatedAt} data={contactsQuery.data} canManage={canManage} />
      )}
    </div>
  );
}

function Directories({ data, canManage }: { data: ContactsResponse; canManage: boolean }) {
  const [fiber, setFiber] = useState(() => normalizeFiber(data.fiber || []));
  const [onpage, setOnpage] = useState(() => data.onpage || []);
  // Save is offered only when a table differs from what the server last returned.
  const [savedFiber, setSavedFiber] = useState(fiber);
  const [savedOnpage, setSavedOnpage] = useState(onpage);

  const fiberSave = useMutation({
    mutationFn: (rows: FiberContact[]) => api.put<{ contacts: FiberContact[] }>("/admin/email-contacts/fiber", {
      contacts: rows.map(({ name, company, email, phone }) => ({ name, company, email, phone: phone || null })),
    }).then(response => response.data),
    onSuccess: result => { setFiber(normalizeFiber(result.contacts)); setSavedFiber(normalizeFiber(result.contacts)); toast({ tone: "success", title: "Fiber contacts saved" }); },
    onError: failed("Fiber contacts not saved"),
  });
  const onpageSave = useMutation({
    mutationFn: (rows: OnpageContact[]) => api.put<{ contacts: OnpageContact[] }>("/admin/email-contacts/onpage", {
      contacts: rows.map(({ department, email }) => ({ department, email })),
    }).then(response => response.data),
    onSuccess: result => { setOnpage(result.contacts); setSavedOnpage(result.contacts); toast({ tone: "success", title: "ONPAGE contacts saved" }); },
    onError: failed("ONPAGE contacts not saved"),
  });
  const fiberImport = useMutation({
    mutationFn: ({ csvText, mode }: { csvText: string; mode: CsvImportMode }) =>
      api.post<ImportResult<FiberContact>>("/admin/email-contacts/fiber/import", { csv_text: csvText, mode }).then(response => response.data),
    onSuccess: result => {
      setFiber(normalizeFiber(result.rows));
      setSavedFiber(normalizeFiber(result.rows));
      toast({ tone: "success", title: "Fiber CSV imported", message: importSummary(result) });
    },
    onError: failed("Fiber CSV not imported"),
  });
  const onpageImport = useMutation({
    mutationFn: ({ csvText, mode }: { csvText: string; mode: CsvImportMode }) =>
      api.post<ImportResult<OnpageContact>>("/admin/email-contacts/onpage/import", { csv_text: csvText, mode }).then(response => response.data),
    onSuccess: result => {
      setOnpage(result.rows);
      setSavedOnpage(result.rows);
      toast({ tone: "success", title: "ONPAGE CSV imported", message: importSummary(result) });
    },
    onError: failed("ONPAGE CSV not imported"),
  });

  return (
    <>
      <ContactTable
        title="Fiber"
        description="Company contacts matched to circuits for Fiber maintenance and outage notices."
        emptyMessage="No Fiber contacts are configured."
        columns={FIBER_COLUMNS}
        rows={fiber}
        setRows={update => { fiberSave.reset(); setFiber(update); }}
        check={checkFiber}
        serverError={fiberSave.isError ? getApiErrorMessage(fiberSave.error) : ""}
        blank={{ name: "", company: "", email: "", phone: "" }}
        canManage={canManage}
        pending={fiberSave.isPending || fiberImport.isPending}
        onSave={() => fiberSave.mutate(fiber)}
        dirty={JSON.stringify(fiber) !== JSON.stringify(savedFiber)}
        csv={{ filename: "fiber-email-contacts", headers: ["name", "company", "email", "phone"] }}
        onExport={() => downloadCsv("fiber-email-contacts.csv", ["name", "company", "email", "phone"], fiber.map(row => [row.name, row.company, row.email, row.phone]))}
        onImport={(csvText, mode) => fiberImport.mutate({ csvText, mode })}
      />
      <ContactTable
        title="ONPAGE"
        description="Department addresses offered as recipients for After-Hours ONPAGE."
        emptyMessage="No ONPAGE contacts are configured."
        columns={ONPAGE_COLUMNS}
        rows={onpage}
        setRows={update => { onpageSave.reset(); setOnpage(update); }}
        check={checkOnpage}
        serverError={onpageSave.isError ? getApiErrorMessage(onpageSave.error) : ""}
        blank={{ department: "", email: "" }}
        canManage={canManage}
        pending={onpageSave.isPending || onpageImport.isPending}
        onSave={() => onpageSave.mutate(onpage)}
        dirty={JSON.stringify(onpage) !== JSON.stringify(savedOnpage)}
        csv={{ filename: "onpage-email-contacts", headers: ["department", "email"] }}
        onExport={() => downloadCsv("onpage-email-contacts.csv", ["department", "email"], onpage.map(row => [row.department, row.email]))}
        onImport={(csvText, mode) => onpageImport.mutate({ csvText, mode })}
      />
    </>
  );
}

function importSummary(result: { mode: CsvImportMode; total: number; added: number; updated: number }) {
  return result.mode === "replace" ? `Replaced with ${result.total} rows.` : `${result.added} added, ${result.updated} updated.`;
}

/** Editable contact table; inputs are read-only for viewers. */
function ContactTable<T extends { id?: number }>({ title, description, emptyMessage, columns, rows, setRows, check, serverError, blank, canManage, pending, onSave, dirty, csv, onExport, onImport }: {
  title: string;
  description: string;
  emptyMessage: string;
  columns: Column<T>[];
  rows: T[];
  setRows: (update: (rows: T[]) => T[]) => void;
  /** Field errors for one row, keyed by column. */
  check: (row: T) => RowErrors;
  /** The last save's server error; "Row N: …" marks that row. */
  serverError: string;
  blank: T;
  canManage: boolean;
  pending: boolean;
  onSave: () => void;
  dirty: boolean;
  /** CSV file name stem and import columns, for the blank template. */
  csv: { filename: string; headers: string[] };
  onExport: () => void;
  onImport: (csvText: string, mode: CsvImportMode) => void;
}) {
  const change = (index: number, key: keyof T, value: string) =>
    setRows(current => current.map((row, rowIndex) => rowIndex === index ? { ...row, [key]: value } : row));
  const [attempted, setAttempted] = useState(false);
  const errors = attempted ? rows.map(check) : [];
  const serverMatch = serverError.match(/^Row (\d+): (.*)$/);
  const serverRow = serverMatch ? Number(serverMatch[1]) - 1 : -1;
  // The server names the field in words ("Name is required.", "Contact phone must…").
  const serverColumn = serverMatch ? columns.find(column => new RegExp(`\\b${column.label}\\b`, "i").test(serverMatch[2]))?.key : undefined;
  const cellError = (index: number, key: string) => errors[index]?.[key] ?? (index === serverRow && key === serverColumn ? serverMatch?.[2] : undefined);
  const save = () => {
    setAttempted(true);
    const index = rows.map(check).findIndex(rowErrors => Object.keys(rowErrors).length > 0);
    if (index < 0) return onSave();
    toast({ tone: "danger", title: `${title} contacts not saved`, message: `Row ${index + 1}: ${Object.values(rows.map(check)[index])[0]}` });
  };

  return (
    <Panel
      flush
      title={`${title} contacts`}
      description={description}
      action={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button size="sm" icon={Download} onClick={onExport} disabled={pending} className="h-9">Export CSV</Button>
          {canManage && <CsvImportControl label={`${title} contacts`} pending={pending} onImport={onImport}
            template={{ filename: `${csv.filename}-template.csv`, headers: csv.headers }} onError={message => toast({ tone: "danger", title: "CSV not imported", message })} />}
        </div>
      }
    >
      {canManage && (
        <div className="flex flex-wrap gap-2 border-b border-line px-5 py-3">
          {/* New rows go first so they appear next to the button on a long list. */}
          <Button size="sm" icon={Plus} disabled={pending} onClick={() => setRows(current => [{ ...blank }, ...current])}>Add contact</Button>
          <Button size="sm" variant="primary" icon={Save} loading={pending} disabled={!dirty} onClick={save}>Save contacts</Button>
        </div>
      )}
      <Table minWidth={560}>
        <thead>
          <tr>
            {columns.map(column => <Th key={column.key}>{column.label}</Th>)}
            {canManage && <Th aria-label="Row actions" className="w-12" />}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={row.id ?? `new-${index}`} className={index === serverRow ? "bg-accent-red/5 shadow-[inset_2px_0_0_var(--accent-red)]" : undefined}>
              {columns.map(column => (
                <Td key={column.key} className="py-2">
                  <Input
                    aria-label={`${title} ${column.label} ${index + 1}`}
                    value={String(row[column.key] ?? "")}
                    placeholder={column.placeholder || column.label}
                    maxLength={column.maxLength}
                    invalid={Boolean(cellError(index, column.key))}
                    title={cellError(index, column.key)}
                    readOnly={!canManage}
                    disabled={pending}
                    onChange={event => change(index, column.key, event.target.value)}
                    className="h-8"
                  />
                </Td>
              ))}
              {canManage && (
                <Td className="py-2">
                  <Button variant="ghost" size="icon-sm" icon={Trash2} aria-label={`Remove ${title} row ${index + 1}`} tooltip="Remove row" disabled={pending}
                    onClick={() => setRows(current => current.filter((_row, rowIndex) => rowIndex !== index))} className="text-accent-red" />
                </Td>
              )}
            </tr>
          ))}
          {rows.length === 0 && <tr><Td colSpan={columns.length + (canManage ? 1 : 0)} className="py-8 text-center text-fg-muted">{emptyMessage}</Td></tr>}
        </tbody>
      </Table>
    </Panel>
  );
}
