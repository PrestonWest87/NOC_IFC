import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { HardHat } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import type { Tone } from "../../components/ui/tones";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { formatInChicago } from "../../utils/timezone";
import { FilterSelect, RowActions, Toolbar } from "../resources/RecordsTabs";
import { CrewWizard } from "./CrewWizard";
import { CREW_IDENTITIES_KEY, type IncidentCrewIdentity } from "./fiberIncidents";

interface ActiveCrewAssignment {
  crewIdentityId: number;
  incidentId: number;
  aLocation: string;
  zLocation: string;
  milestone: "ASSIGNED" | "DISPATCHED" | "ON_SITE" | "WORK_STARTED" | "WORK_COMPLETED";
}

const MILESTONES: Record<ActiveCrewAssignment["milestone"], { label: string; tone: Tone }> = {
  ASSIGNED: { label: "Assigned", tone: "neutral" },
  DISPATCHED: { label: "Dispatched", tone: "warning" },
  ON_SITE: { label: "On site", tone: "alert" },
  WORK_STARTED: { label: "Working", tone: "accent" },
  WORK_COMPLETED: { label: "Work complete", tone: "success" },
};

const contact = (value: string | null, href: string) => value
  ? <a href={`${href}${value}`} className="hover:underline">{value}</a>
  : <span className="text-fg-muted">—</span>;

/**
 * Crews that can be assigned to fiber incidents, laid out like the Resource Allocation Personnel tab, with each crew's
 * current active incident. Manage Fiber Incidents adds, edits, and deletes; a crew ever assigned cannot be deleted.
 */
export function CrewsTab({ canEdit, onIncident }: { canEdit: boolean; onIncident: (incidentId: number) => void }) {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [type, setType] = useState("");
  const [status, setStatus] = useState("");
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<IncidentCrewIdentity | null>(null);
  const crews = useQuery({
    queryKey: CREW_IDENTITIES_KEY,
    queryFn: () => api.get<IncidentCrewIdentity[]>("/fiber-incidents/crew-identities").then(response => response.data),
    staleTime: 30_000,
  });
  const assignments = useQuery({
    queryKey: ["fiber-incidents", "crew-assignments"],
    queryFn: () => api.get<ActiveCrewAssignment[]>("/fiber-incidents/crew-identities/active-assignments").then(response => response.data),
    refetchInterval: 15_000,
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.delete(`/fiber-incidents/crew-identities/${id}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: CREW_IDENTITIES_KEY });
      toast({ tone: "success", title: "Crew deleted" });
    },
    onError: error => toast({ tone: "danger", title: "Not deleted", message: getApiErrorMessage(error, "The crew could not be deleted.") }),
  });
  const all = crews.data ?? [];
  const byCrew = useMemo(() => new Map((assignments.data ?? []).map(item => [item.crewIdentityId, item])), [assignments.data]);
  const term = search.trim().toLowerCase();
  const rows = useMemo(() => all.filter(crew =>
    (!type || crew.crewType === type)
    && (!status || (status === "assigned") === byCrew.has(crew.id))
    && (!term || [crew.crewName, crew.companyName, crew.leadName, crew.email, crew.phone].some(text => text?.toLowerCase().includes(term)))),
  [all, type, status, term, byCrew]);

  return (
    <div className="grid gap-4">
      <Toolbar search={search} onSearch={setSearch} placeholder="Search crews" shown={rows.length} total={all.length} noun="crews"
        onAdd={canEdit ? () => setAdding(true) : undefined}
        filters={<>
          <FilterSelect label="Crew type" all="All crew types" value={type} options={{ AECC: "AECC", CONTRACTOR: "Contractor" }} onChange={setType} />
          <FilterSelect label="Assignment" all="All assignments" value={status} options={{ assigned: "On an incident", available: "Available" }} onChange={setStatus} />
        </>} />
      <Panel flush>
        {crews.isPending ? <div className="p-5"><Skeleton className="h-64" /></div>
          : crews.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(crews.error, "Crews could not be loaded.")}</Notice></div>
            : rows.length === 0 ? <EmptyState icon={HardHat} title={all.length ? "No crews match the filters" : "No crews yet"}
                description={!all.length && canEdit ? "Add a crew so it can be assigned to fiber incidents." : undefined} />
              : (
                <Table minWidth={1100}>
                  <thead><tr><Th>Crew</Th><Th>Type</Th><Th>Company</Th><Th>Lead</Th><Th>Assignment</Th><Th>Email</Th><Th>Phone</Th><Th>Added</Th>{canEdit && <Th><span className="sr-only">Actions</span></Th>}</tr></thead>
                  <tbody>
                    {rows.map(crew => (
                      <tr key={crew.id}>
                        <Td className="font-semibold text-fg">{crew.crewName}</Td>
                        <Td><Badge tone={crew.crewType === "AECC" ? "info" : "violet"}>{crew.crewType === "AECC" ? "AECC" : "Contractor"}</Badge></Td>
                        <Td>{crew.companyName ?? <span className="text-fg-muted">—</span>}</Td>
                        <Td>{crew.leadName ?? <span className="text-fg-muted">—</span>}</Td>
                        <Td><Assignment assignment={byCrew.get(crew.id)} onIncident={onIncident} /></Td>
                        <Td>{contact(crew.email, "mailto:")}</Td>
                        <Td className="whitespace-nowrap">{contact(crew.phone, "tel:")}</Td>
                        <Td><span className="text-[11px] text-fg-muted">{formatInChicago(crew.createdAtUtc)}</span></Td>
                        {canEdit && <Td><RowActions name={crew.crewName} onEdit={() => setEditing(crew)} onDelete={() => remove.mutate(crew.id)}
                          deleting={remove.isPending && remove.variables === crew.id}
                          deleteNote="A crew that has ever been assigned to an incident is kept for that incident's record and cannot be deleted." /></Td>}
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
      </Panel>
      {adding && <CrewWizard onClose={() => setAdding(false)} />}
      {editing && <CrewWizard editing={editing} onClose={() => setEditing(null)} />}
    </div>
  );
}

function Assignment({ assignment, onIncident }: { assignment?: ActiveCrewAssignment; onIncident: (incidentId: number) => void }) {
  if (!assignment) return <span className="text-[11px] text-fg-muted">Available</span>;
  const milestone = MILESTONES[assignment.milestone];
  return (
    <div className="grid justify-items-start gap-1">
      <button type="button" onClick={() => onIncident(assignment.incidentId)} className="text-left text-xs text-fg hover:underline">
        #{assignment.incidentId} · {assignment.aLocation} → {assignment.zLocation}
      </button>
      <Badge tone={milestone.tone}>{milestone.label}</Badge>
    </div>
  );
}
