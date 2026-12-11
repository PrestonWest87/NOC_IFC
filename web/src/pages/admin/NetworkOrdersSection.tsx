import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Download, Plus, Save, Trash2 } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Input } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import { Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { SearchableMultiSelect, type SearchableMultiSelectOption } from "../../components/SearchableMultiSelect";
import api, { getApiErrorMessage } from "../../utils/api";
import { downloadCsv } from "../../utils/csv";
import { toast } from "../../utils/toast";
import { CsvImportControl, type CsvImportMode } from "../../components/CsvImportControl";

type NetworkOrderRow = {
  id?: number;
  a_location: string;
  z_location: string;
  circuit_network_order_id: string;
  company: string;
  associated_circuit_network_order_ids: string[];
};
type EditableField = "a_location" | "z_location" | "circuit_network_order_id" | "company";
type ImportResult = { rows: NetworkOrderRow[]; mode: CsvImportMode; total: number; added: number; updated: number };

const EMPTY_ROW: NetworkOrderRow = { a_location: "", z_location: "", circuit_network_order_id: "", company: "", associated_circuit_network_order_ids: [] };
// Circuit ID comes first and is pinned, so it stays fully visible while the table scrolls sideways.
const COLUMNS: { key: EditableField; label: string; maxLength: number }[] = [
  { key: "circuit_network_order_id", label: "Circuit / network order ID", maxLength: 200 },
  { key: "company", label: "Company", maxLength: 200 },
  { key: "a_location", label: "A location", maxLength: 250 },
  { key: "z_location", label: "Z location", maxLength: 250 },
];
const PINNED = "sticky left-0 z-10 bg-card";
const CSV_HEADERS = ["a_location", "z_location", "circuit_network_order_id", "company", "associated_circuit_network_order_ids"];

const key = (id: string) => id.trim().toLocaleLowerCase();

/** A/Z circuit and network-order references with reciprocal associations. Administrators edit and import. */
export function NetworkOrdersSection({ canManage }: { canManage: boolean }) {
  const recordsQuery = useQuery({
    queryKey: ["settings-network-orders"],
    queryFn: () => api.get<{ records?: NetworkOrderRow[] }>("/settings/network-orders").then(response => response.data),
  });

  return (
    <div className="grid gap-5">
      <SectionHeader
        title="Network orders & circuits"
        description="A/Z circuit references. Associations are reciprocal; Operational Email includes only the immediate associations of explicitly selected circuits. CSV supports an optional semicolon-separated associated IDs column."
      />
      {!canManage && <Notice>Read-only. An administrator edits and imports these records.</Notice>}
      {recordsQuery.isLoading && <Skeleton className="h-64" />}
      {recordsQuery.isError && <Notice tone="danger">{getApiErrorMessage(recordsQuery.error, "Network orders and circuits could not be loaded.")}</Notice>}
      {recordsQuery.data && <Records key={recordsQuery.dataUpdatedAt} initial={recordsQuery.data.records || []} canManage={canManage} />}
    </div>
  );
}

function Records({ initial, canManage }: { initial: NetworkOrderRow[]; canManage: boolean }) {
  const [records, setRecords] = useState(initial);
  // Save is offered only when the rows differ from what the server last returned.
  const [saved, setSaved] = useState(initial);
  const dirty = JSON.stringify(records) !== JSON.stringify(saved);

  const save = useMutation({
    mutationFn: (rows: NetworkOrderRow[]) => api.put<{ records: NetworkOrderRow[] }>("/admin/network-orders", {
      records: rows.map(({ a_location, z_location, circuit_network_order_id, company, associated_circuit_network_order_ids }) => ({
        a_location, z_location, circuit_network_order_id, company, associated_circuit_network_order_ids,
      })),
    }).then(response => response.data),
    onSuccess: result => { setRecords(result.records); setSaved(result.records); toast({ tone: "success", title: "Network orders and circuits saved" }); },
    onError: error => toast({ tone: "danger", title: "Records not saved", message: getApiErrorMessage(error) }),
  });
  const importCsv = useMutation({
    mutationFn: ({ csvText, mode }: { csvText: string; mode: CsvImportMode }) =>
      api.post<ImportResult>("/admin/network-orders/import", { csv_text: csvText, mode }).then(response => response.data),
    onSuccess: result => {
      setRecords(result.rows);
      setSaved(result.rows);
      toast({ tone: "success", title: "CSV imported", message: result.mode === "replace" ? `Replaced with ${result.total} rows.` : `${result.added} added, ${result.updated} updated.` });
    },
    onError: error => toast({ tone: "danger", title: "CSV not imported", message: getApiErrorMessage(error) }),
  });
  const pending = save.isPending || importCsv.isPending;

  /** Set a row's associations and add/remove the reciprocal link on each affected row. */
  const updateAssociations = (rowIndex: number, associatedIds: string[]) => {
    setRecords(current => {
      const sourceId = current[rowIndex]?.circuit_network_order_id.trim();
      if (!sourceId) return current;
      const sourceKey = key(sourceId);
      const previousIds = new Set((current[rowIndex].associated_circuit_network_order_ids || []).map(key));
      const uniqueIds = Array.from(new Map(associatedIds.map(id => [key(id), id])).values());
      const nextIds = new Set(uniqueIds.map(key));
      return current.map((record, index) => {
        if (index === rowIndex) return { ...record, associated_circuit_network_order_ids: uniqueIds };
        const recordKey = key(record.circuit_network_order_id);
        const wasAssociated = previousIds.has(recordKey);
        const isAssociated = nextIds.has(recordKey);
        if (!recordKey || wasAssociated === isAssociated) return record;
        const others = record.associated_circuit_network_order_ids || [];
        return { ...record, associated_circuit_network_order_ids: isAssociated ? [...others, sourceId] : others.filter(id => key(id) !== sourceKey) };
      });
    });
  };

  /** Edit a field; renaming a circuit ID renames it in every other row's associations. */
  const changeField = (rowIndex: number, field: EditableField, value: string) => {
    setRecords(current => {
      const oldId = field === "circuit_network_order_id" ? current[rowIndex].circuit_network_order_id.trim() : "";
      const newId = value.trim();
      return current.map((record, index) => {
        if (index === rowIndex) {
          const associations = field === "circuit_network_order_id" && newId
            ? (record.associated_circuit_network_order_ids || []).filter(id => key(id) !== key(newId))
            : record.associated_circuit_network_order_ids || [];
          return { ...record, [field]: value, associated_circuit_network_order_ids: associations };
        }
        if (field !== "circuit_network_order_id" || !oldId || oldId === newId) return record;
        return {
          ...record,
          associated_circuit_network_order_ids: (record.associated_circuit_network_order_ids || []).flatMap(id => key(id) !== key(oldId) ? [id] : newId ? [newId] : []),
        };
      });
    });
  };

  /** Remove a row and its ID from every other row's associations. */
  const removeRow = (rowIndex: number) => {
    setRecords(current => {
      const removedKey = key(current[rowIndex]?.circuit_network_order_id ?? "");
      return current.filter((_record, index) => index !== rowIndex).map(record => ({
        ...record,
        associated_circuit_network_order_ids: (record.associated_circuit_network_order_ids || []).filter(id => key(id) !== removedKey),
      }));
    });
  };

  // Only circuit IDs that appear exactly once can be associated.
  const idCounts = new Map<string, number>();
  records.forEach(record => {
    const recordKey = key(record.circuit_network_order_id);
    if (recordKey) idCounts.set(recordKey, (idCounts.get(recordKey) || 0) + 1);
  });
  const associationOptions: SearchableMultiSelectOption[] = records.flatMap(record => {
    const circuitId = record.circuit_network_order_id.trim();
    if (!circuitId || idCounts.get(key(circuitId)) !== 1) return [];
    return [{ value: circuitId, label: `${circuitId} · ${record.company} · ${record.a_location} → ${record.z_location}` }];
  });

  // Size the ID input to the longest ID so no value is ever clipped.
  const idWidth = `${Math.max(18, ...records.map(record => record.circuit_network_order_id.length)) + 4}ch`;

  return (
    <Panel
      flush
      title="Circuit and network order records"
      description={`${records.length} record${records.length === 1 ? "" : "s"}`}
      action={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button size="sm" icon={Download} disabled={pending} className="h-9"
            onClick={() => downloadCsv("network-orders-and-circuits.csv", CSV_HEADERS, records.map(row => [
              row.a_location, row.z_location, row.circuit_network_order_id, row.company, (row.associated_circuit_network_order_ids || []).join("; "),
            ]))}>Export CSV</Button>
          {canManage && <CsvImportControl label="network orders and circuits" template={{ filename: "network-orders-and-circuits-template.csv", headers: CSV_HEADERS }} pending={pending} onImport={(csvText, mode) => importCsv.mutate({ csvText, mode })}
            onError={message => toast({ tone: "danger", title: "CSV not imported", message })} />}
        </div>
      }
    >
      {canManage && (
        <div className="flex flex-wrap gap-2 border-b border-line px-5 py-3">
          {/* New rows go first so they appear next to the button on a long list. */}
          <Button size="sm" icon={Plus} disabled={pending} onClick={() => setRecords(rows => [{ ...EMPTY_ROW }, ...rows])}>Add record</Button>
          <Button size="sm" variant="primary" icon={Save} loading={save.isPending} disabled={importCsv.isPending || !dirty} onClick={() => save.mutate(records)}>Save records</Button>
        </div>
      )}
      <Table minWidth={1100} compact>
        <thead>
          <tr>
            {COLUMNS.map(column => <Th key={column.key} className={column.key === "circuit_network_order_id" ? PINNED : undefined}>{column.label}</Th>)}
            <Th>Associated circuit / network order IDs</Th>
            {canManage && <Th aria-label="Row actions" className="w-12" />}
          </tr>
        </thead>
        <tbody>
          {records.map((row, index) => (
            <tr key={row.id ?? `new-${index}`} className="align-top">
              {COLUMNS.map(column => (
                <Td key={column.key} className={column.key === "circuit_network_order_id" ? `${PINNED} py-2` : "py-2"}>
                  <Input aria-label={`${column.label} ${index + 1}`} value={row[column.key]} maxLength={column.maxLength} readOnly={!canManage} disabled={pending}
                    onChange={event => changeField(index, column.key, event.target.value)}
                    {...(column.key === "circuit_network_order_id"
                      ? { className: "h-8 font-mono", style: { width: idWidth }, title: row.circuit_network_order_id }
                      : { className: "h-8 min-w-40" })} />
                </Td>
              ))}
              <Td className="min-w-72 py-2">
                <SearchableMultiSelect
                  label={`Associated circuit IDs for row ${index + 1}`}
                  options={associationOptions.filter(option => key(option.value) !== key(row.circuit_network_order_id))}
                  value={row.associated_circuit_network_order_ids || []}
                  onChange={values => updateAssociations(index, values)}
                  disabled={!canManage || pending || !row.circuit_network_order_id.trim()}
                  placeholder="Choose associated circuits"
                  noOptionsMessage="No other unique circuit IDs are available."
                />
              </Td>
              {canManage && (
                <Td className="py-2">
                  <Button variant="ghost" size="icon-sm" icon={Trash2} aria-label={`Remove network order row ${index + 1}`} tooltip="Remove row" disabled={pending}
                    onClick={() => removeRow(index)} className="text-accent-red" />
                </Td>
              )}
            </tr>
          ))}
          {records.length === 0 && <tr><Td colSpan={COLUMNS.length + 1 + (canManage ? 1 : 0)} className="py-8 text-center text-fg-muted">No network orders or circuits are configured.</Td></tr>}
        </tbody>
      </Table>
    </Panel>
  );
}
