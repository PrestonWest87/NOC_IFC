import { useMemo, useState } from "react";
import { MapPin, Search } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Badge } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Input } from "../../components/ui/Form";
import { LEVEL_TONE, priorityTier, SPC_ORDER, type Location } from "./geo";

/** Every monitored location with its current SPC Day 1 risk, highest risk first. */
export function MatrixTab({ sites, loading }: { sites: Location[]; loading: boolean }) {
  const [filter, setFilter] = useState("");
  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    const rank = (risk?: string) => { const index = SPC_ORDER.indexOf(risk || "None"); return index < 0 ? 99 : index; };
    return sites
      .filter(site => !needle || [site.name, site.loc_type, site.district].some(value => value?.toLowerCase().includes(needle)))
      .sort((a, b) => (rank(a.current_spc_risk) - rank(b.current_spc_risk)) || (priorityTier(a.priority) - priorityTier(b.priority)) || a.name.localeCompare(b.name));
  }, [sites, filter]);

  return (
    <Panel flush title="Infrastructure matrix" description={`${sites.length} monitored locations with the current SPC convective outlook`}
      action={
        <label className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={filter} onChange={e => setFilter(e.target.value)} placeholder="Filter" aria-label="Filter locations" className="h-8 w-40 pr-2 pl-8 text-xs sm:w-56" />
        </label>
      }>
      {loading ? <div className="p-5"><Skeleton className="h-72" /></div>
        : rows.length === 0 ? <EmptyState icon={MapPin} title="No locations" description={sites.length ? "Nothing matches this filter." : "No monitored locations to show. Add sites in Administration → Facilities & sites, or widen the facility filters on the Geospatial overlay."} />
        : (
          <Table minWidth={560} compact>
            <thead><tr><Th>Name</Th><Th>Type</Th><Th>District</Th><Th>Priority</Th><Th>SPC risk</Th></tr></thead>
            <tbody>
              {rows.map(site => (
                <tr key={site.id ?? site.name}>
                  <Td className="font-medium text-fg">{site.name}</Td>
                  <Td>{site.loc_type || "—"}</Td>
                  <Td>{site.district || "—"}</Td>
                  <Td>P{priorityTier(site.priority)}</Td>
                  <Td>{site.current_spc_risk && site.current_spc_risk !== "None" ? <Badge tone={LEVEL_TONE[site.current_spc_risk] ?? "neutral"}>{site.current_spc_risk}</Badge> : <span className="text-fg-muted">None</span>}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
    </Panel>
  );
}
