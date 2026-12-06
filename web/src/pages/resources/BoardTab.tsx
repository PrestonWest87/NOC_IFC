import { useEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent, type ReactNode } from "react";
import { ScatterplotLayer } from "@deck.gl/layers";
import type { MapViewState, PickingInfo } from "@deck.gl/core";
import "maplibre-gl/dist/maplibre-gl.css";
import { Activity, CheckCircle2, Gauge, HardHat, MapPin, MoreHorizontal, Send, TriangleAlert, Truck, type LucideIcon } from "lucide-react";
import { ConusMap } from "../../components/ConusMap";
import { MapContainer } from "../../components/MapContainer";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { Dialog } from "../../components/ui/Dialog";
import { EmptyState, Stat } from "../../components/ui/Data";
import { Field, Input, Select } from "../../components/ui/Form";
import type { Tone } from "../../components/ui/tones";
import { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import { toast } from "../../utils/toast";
import {
  CATEGORIES, PERSONNEL_STATUSES, SITE_STATUS, byUrgency, equipmentSiteId, equipmentStatus, personnelSiteId, personnelStatus, sitePriority, useAssign,
  type Assignment, type Equipment, type Personnel, type ResourceData, type ResourceSite,
} from "./resources";

const ARKANSAS_VIEW: MapViewState = { latitude: 34.85, longitude: -92.4, zoom: 6.7, pitch: 0 };
const MAP_HEIGHT = "clamp(520px, calc(100dvh - 320px), 900px)";
const TECH_ORDER = Object.keys(PERSONNEL_STATUSES);
type Action = [string, () => void];
type SiteResources = { techs: Personnel[]; items: Equipment[] };

/**
 * Allocation board: preparedness figures, the fiber-site map beside the allocation form, and the sites with
 * resources assigned. Viewing needs the page grant; changes need Allocate or Manage Resources.
 */
export function BoardTab({ data, canAllocate }: { data: ResourceData; canAllocate: boolean }) {
  const { sites, equipment, personnel, home } = data;
  const [target, setTarget] = useState("");
  const [managing, setManaging] = useState<number | null>(null);
  const [hover, setHover] = useState<{ x: number; y: number; lines: string[] } | null>(null);
  const allocateRef = useRef<HTMLDivElement>(null);
  const assign = useAssign();

  const siteName = (id: number) => sites.find(site => site.id === id)?.name ?? `Site ${id}`;
  // Resources at each fiber site; permanently installed equipment is part of the site, not an assignment.
  const assignments = useMemo(() => {
    const bySite = new Map<number, SiteResources>();
    const at = (id: number) => bySite.get(id) ?? bySite.set(id, { techs: [], items: [] }).get(id)!;
    personnel.forEach(tech => { const id = personnelSiteId(tech); if (id != null) at(id).techs.push(tech); });
    equipment.forEach(item => { const id = equipmentSiteId(item); if (id != null && !item.is_permanent) at(id).items.push(item); });
    const site = (id: number): ResourceSite => sites.find(entry => entry.id === id) ?? { id, name: `Site ${id}`, status: "up", priority: null } as ResourceSite;
    return [...bySite.entries()].sort(([a], [b]) => byUrgency(site(a), site(b)));
  }, [personnel, equipment, sites]);
  const resourcesAt = (id: number): SiteResources => assignments.find(([siteId]) => siteId === id)?.[1] ?? { techs: [], items: [] };

  const run = (changes: Assignment[], text: string, after?: () => void) => assign.mutate(changes, {
    onSuccess: () => { toast({ tone: "success", title: text }); after?.(); },
    onError: error => toast({ tone: "danger", title: "Assignment not saved", message: getApiErrorMessage(error, "The assignment could not be saved.") }),
  });

  // Close-out actions. Equipment carried by a tech follows the tech, so moving the tech moves it too.
  // ponytail: returned equipment comes back READY; whether it should need a check first (NOT_READY) is still open.
  const carriedBy = (tech: Personnel) => equipment.filter(item => item.location.tech_id === tech.id);
  const returnItem = (item: Equipment, from: string): Assignment =>
    ({ type: "equipment", id: item.id, body: { status: "READY", status_description: `Returned to ${home} from ${from}`, location_kind: "CAMPUS" } });
  const leaveItem = (item: Equipment, siteId: number, text: string): Assignment =>
    ({ type: "equipment", id: item.id, body: { status: "DEPLOYED", status_description: text, location_kind: "SITE", site_id: siteId } });
  const techTo = (tech: Personnel, status: string, siteId: number): Assignment =>
    ({ type: "personnel", id: tech.id, body: { status, site_kind: "SITE", site_id: siteId } });
  const arrived = (tech: Personnel, siteId: number) => run([techTo(tech, "ON_SITE", siteId)], `${tech.name} is on site`);
  const headingBack = (tech: Personnel, siteId: number, name: string, leaveEquipment: boolean) => run([
    ...(leaveEquipment ? carriedBy(tech).map(item => leaveItem(item, siteId, `Left at ${name} by ${tech.name}`)) : []),
    techTo(tech, "RETURNING", siteId),
  ], `${tech.name} is heading back${leaveEquipment && carriedBy(tech).length ? "; equipment left at site" : ""}`);
  const backAtBase = (tech: Personnel, from: string) => run([
    ...carriedBy(tech).map(item => returnItem(item, from)),
    { type: "personnel", id: tech.id, body: { status: "AVAILABLE", site_kind: "CAMPUS" } },
  ], `${tech.name} is back at ${home}`);
  const clearSite = (siteId: number, name: string, techs: Personnel[]) => run(
    techs.filter(tech => tech.status !== "RETURNING").map(tech => techTo(tech, "RETURNING", siteId)),
    `${name} cleared: techs heading back; equipment left there stays deployed until picked up`);
  const pickUp = (item: Equipment, tech: Personnel) => run([{ type: "equipment", id: item.id,
    body: { status: "DEPLOYED", status_description: `Picked up by ${tech.name}`, location_kind: "TECH", tech_id: tech.id } }], `${tech.name} picked up ${item.name}`);

  /** Rows for the techs and equipment at one site, with their action menus; shared by the cards and the site dialog. */
  const siteRows = (id: number, { techs, items }: SiteResources) => {
    const name = siteName(id);
    const present = techs.filter(tech => tech.status !== "RETURNING");
    return [
      ...techs.map(tech => {
        const carrying = carriedBy(tech);
        const actions: Action[] = [
          ...(tech.status === "EN_ROUTE" ? [["Arrived", () => arrived(tech, id)] as Action] : []),
          ...(tech.status === "RETURNING" ? [] : carrying.length
            ? [["Heading back, leave equipment", () => headingBack(tech, id, name, true)], ["Heading back, take equipment", () => headingBack(tech, id, name, false)]] as Action[]
            : [["Heading back", () => headingBack(tech, id, name, false)]] as Action[]),
          ["Back at base", () => backAtBase(tech, name)],
        ];
        const status = personnelStatus(tech.status);
        return <AssignmentRow key={`t${tech.id}`} icon={HardHat} name={tech.name} title={tech.contact} status={status.label} tone={status.tone}
          note={carrying.length ? `Carrying ${carrying.map(item => item.name).join(", ")}` : ""} actions={canAllocate ? actions : []} disabled={assign.isPending} />;
      }),
      ...items.map(item => {
        const actions: Action[] = [
          ...(item.location.kind === "TECH" ? [["Leave at site", () => run([leaveItem(item, id, `Left at ${name}`)], `${item.name} left at ${name}`)] as Action] : []),
          ...(item.location.kind === "SITE" ? present.map(tech => [`Pick up with ${tech.name}`, () => pickUp(item, tech)] as Action) : []),
          ["Return to base", () => run([returnItem(item, name)], `${item.name} returned to ${home}`)],
        ];
        const status = equipmentStatus(item.status);
        return <AssignmentRow key={`e${item.id}`} icon={Truck} name={item.name} status={status.label} tone={status.tone}
          note={item.location.kind === "TECH" ? `With ${item.location.tech_name}` : present.length ? "" : "Awaiting pickup"}
          actions={canAllocate ? actions : []} disabled={assign.isPending} />;
      }),
    ];
  };

  const layers = useMemo(() => {
    const placed = sites.filter(site => site.lat != null && site.lon != null);
    const staffed = new Set(assignments.map(([id]) => id));
    return [
      new ScatterplotLayer<ResourceSite>({
        id: "resource-sites", data: placed, pickable: true, stroked: true,
        getPosition: site => [site.lon!, site.lat!],
        getFillColor: site => SITE_STATUS[site.status].color,
        getRadius: site => site.status === "up" ? 2000 : 4000, radiusMinPixels: 4, radiusMaxPixels: 15,
        getLineColor: site => site.under_maintenance ? [59, 130, 246, 255] : [255, 255, 255, 220],
        getLineWidth: site => site.under_maintenance ? 4 : 1, lineWidthUnits: "pixels",
      }),
      // Orange ring: resources assigned here. Yellow ring: site cleared but resources still there. Cyan ring: the allocation target.
      new ScatterplotLayer<ResourceSite>({
        id: "resource-assigned", data: placed.filter(site => staffed.has(site.id)), stroked: true, filled: false,
        getPosition: site => [site.lon!, site.lat!], getRadius: 6500, radiusMinPixels: 9, radiusMaxPixels: 22,
        getLineColor: site => site.status === "up" ? [234, 179, 8, 255] : [249, 115, 22, 255], getLineWidth: 3, lineWidthUnits: "pixels",
      }),
      new ScatterplotLayer<ResourceSite>({
        id: "resource-target", data: placed.filter(site => String(site.id) === target), stroked: true, filled: false,
        getPosition: site => [site.lon!, site.lat!], getRadius: 9000, radiusMinPixels: 13, radiusMaxPixels: 28,
        getLineColor: [34, 211, 238, 255], getLineWidth: 3, lineWidthUnits: "pixels",
      }),
    ];
  }, [sites, assignments, target]);

  const onHover = (info: PickingInfo<ResourceSite>) => {
    const site = info.object;
    if (!site || info.layer?.id !== "resource-sites") { setHover(null); return; }
    const here = resourcesAt(site.id);
    setHover({ x: info.x, y: info.y, lines: [
      site.name, `${SITE_STATUS[site.status].label} · ${site.alert_count} unresolved alert(s)`,
      priorityText(site.priority),
      site.under_maintenance ? "Under maintenance" : "",
      here.techs.length ? `Techs: ${here.techs.map(tech => `${tech.name} (${personnelStatus(tech.status).label})`).join(", ")}` : "",
      here.items.length ? `Equipment: ${here.items.map(item => item.name).join(", ")}` : "",
      "Click to manage this site",
    ].filter(Boolean) });
  };

  const allocateTo = (id: number) => {
    setTarget(String(id));
    setManaging(null);
    requestAnimationFrame(() => allocateRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" }));
  };

  return (
    <div className="grid gap-5">
      <Preparedness data={data} />
      {data.failed && <Notice tone="danger">{getApiErrorMessage(data.failed.error, "Resource data could not be loaded.")}</Notice>}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="relative min-w-0">
          <MapContainer height={MAP_HEIGHT}>
            <ConusMap layers={layers} initialViewState={ARKANSAS_VIEW} onHover={onHover}
              onClick={(info: PickingInfo<ResourceSite>) => { if (info.object && info.layer?.id === "resource-sites") setManaging(info.object.id); }}
              getCursor={({ isDragging, isHovering }) => isDragging ? "grabbing" : isHovering ? "pointer" : "grab"} />
            {hover && (
              <div className="pointer-events-none absolute z-30 grid max-w-72 gap-0.5 rounded-sm border border-line bg-card px-3 py-2 text-[11px] text-fg-secondary shadow-lg"
                style={{ left: hover.x + 12, top: hover.y - 8 }}>
                {hover.lines.map((line, index) => <span key={line} className={index === 0 ? "font-semibold text-fg" : undefined}>{line}</span>)}
              </div>
            )}
            <div role="group" aria-label="Map legend"
              className="absolute bottom-3 left-3 z-20 flex max-w-[calc(100%-1.5rem)] flex-wrap gap-x-3 gap-y-1 rounded-sm border border-line bg-card/95 px-3 py-2 text-[11px] text-fg-secondary shadow-md">
              {Object.values(SITE_STATUS).map(({ label, swatch }) => (
                <span key={label} className="inline-flex items-center gap-1.5 whitespace-nowrap">
                  <span className="size-2.5 rounded-full border border-white/70" style={{ background: swatch }} aria-hidden />{label}
                </span>
              ))}
              <LegendRing color="#f97316" label="Resources assigned" />
              <LegendRing color="#eab308" label="Cleared, resources still there" />
              <LegendRing color="#3b82f6" label="Maintenance" />
            </div>
          </MapContainer>
        </div>

        <RosterPanel data={data} />
      </div>

      {canAllocate && (
        <div ref={allocateRef} className="scroll-mt-5">
          <AllocatePanel data={data} target={target} setTarget={setTarget} assign={run} pending={assign.isPending} />
        </div>
      )}

      <section aria-labelledby="active-assignments" className="grid gap-3">
        <div className="flex items-baseline justify-between gap-3">
          <h2 id="active-assignments" className="text-sm font-semibold text-fg">Active assignments</h2>
          <span className="text-[11px] text-fg-muted">{assignments.length} {assignments.length === 1 ? "site" : "sites"} · most urgent first · select a site name to manage it</span>
        </div>
        {assignments.length === 0
          ? <Panel><EmptyState icon={MapPin} title="Nothing assigned" description={`All techs and equipment are at ${home} or offsite.`} /></Panel>
          : (
            <div className="grid items-start gap-4 lg:grid-cols-2 2xl:grid-cols-3">
              {assignments.map(([id, here]) => {
                const site = sites.find(entry => entry.id === id);
                const cleared = site?.status === "up";
                const present = here.techs.filter(tech => tech.status !== "RETURNING");
                return (
                  <section key={id} aria-label={siteName(id)} className={cx("border bg-card", cleared ? "border-accent-yellow/60" : "border-line")}>
                    <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
                      <button type="button" onClick={() => setManaging(id)} className="min-w-0 truncate text-left text-xs font-semibold text-fg hover:text-accent-cyan">{siteName(id)}</button>
                      {cleared ? <Badge tone="warning">Cleared</Badge> : site && <Badge tone={SITE_STATUS[site.status].tone}>{SITE_STATUS[site.status].label}</Badge>}
                      {!cleared && <PriorityBadge priority={site?.priority} />}
                      {canAllocate && present.length > 0 && (
                        <Button size="sm" variant="ghost" icon={CheckCircle2} disabled={assign.isPending} onClick={() => clearSite(id, siteName(id), here.techs)} className="ml-auto"
                          title="Every tech here heads back with what they carry; equipment left at the site stays deployed until picked up">Clear site</Button>
                      )}
                    </header>
                    <div className="divide-y divide-line">{siteRows(id, here)}</div>
                  </section>
                );
              })}
            </div>
          )}
      </section>

      {managing != null && (() => {
        const site = sites.find(entry => entry.id === managing);
        if (!site) return null;
        const here = resourcesAt(managing);
        const installed = equipment.filter(item => item.is_permanent && item.location.site_id === managing);
        const present = here.techs.filter(tech => tech.status !== "RETURNING");
        const cleared = site.status === "up" && (here.techs.length > 0 || here.items.length > 0);
        return (
          <Dialog open onClose={() => setManaging(null)} title={site.name}
            description={`${site.alert_count} unresolved alert(s)${site.loc_type ? ` · ${site.loc_type}` : ""}`}
            footer={canAllocate && <>
              {present.length > 0 && <Button icon={CheckCircle2} disabled={assign.isPending} onClick={() => clearSite(managing, site.name, here.techs)}>Clear site</Button>}
              <Button variant="primary" icon={Send} onClick={() => allocateTo(managing)}>Allocate to this site</Button>
            </>}>
            <div className="grid gap-4">
              <div className="flex flex-wrap gap-2">
                <Badge tone={SITE_STATUS[site.status].tone}>{SITE_STATUS[site.status].label}</Badge>
                <PriorityBadge priority={site.priority} />
                {cleared && <Badge tone="warning">Cleared</Badge>}
                {site.under_maintenance && <Badge tone="info">Under maintenance</Badge>}
              </div>
              <div>
                <h3 className="mb-1 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Resources here</h3>
                {here.techs.length + here.items.length === 0
                  ? <p className="py-3 text-xs text-fg-muted">No techs or equipment are assigned to this site.</p>
                  : <div className="divide-y divide-line border-y border-line">{siteRows(managing, here)}</div>}
              </div>
              {installed.length > 0 && (
                <p className="text-[11px] text-fg-muted">Installed: {installed.map(item => `${item.name} (${equipmentStatus(item.status).label})`).join(", ")}</p>
              )}
            </div>
          </Dialog>
        );
      })()}
    </div>
  );
}

function LegendRing({ color, label }: { color: string; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span className="size-2.5 rounded-full border-2" style={{ borderColor: color }} aria-hidden />{label}
    </span>
  );
}

/** Send selected techs (en route) and ready equipment (deployed, direct or carried by a selected tech) to a fiber site. */
function AllocatePanel({ data, target, setTarget, assign, pending }: {
  data: ResourceData; target: string; setTarget: (id: string) => void;
  assign: (changes: Assignment[], text: string, after?: () => void) => void; pending: boolean;
}) {
  const [techIds, setTechIds] = useState<string[]>([]);
  const [equipmentIds, setEquipmentIds] = useState<string[]>([]);
  const [carrierChoice, setCarrierChoice] = useState("");
  const [note, setNote] = useState("");
  const site = data.sites.find(entry => String(entry.id) === target);
  const onDuty = data.personnel.filter(tech => tech.status !== "OFF_DUTY");
  const ready = data.equipment.filter(item => item.status === "READY" && !item.is_permanent);
  // A carrier must be one of the techs going; deselecting that tech falls back to direct delivery.
  const carrier = techIds.includes(carrierChoice) ? carrierChoice : "";

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!site || (techIds.length === 0 && equipmentIds.length === 0)) return;
    const description = note.trim() || `Allocated to ${site.name}`;
    assign([
      // Techs first so equipment assigned to a tech already resolves to the target site.
      ...techIds.map(id => ({ type: "personnel" as const, id: Number(id), body: { status: "EN_ROUTE", site_kind: "SITE", site_id: site.id } })),
      ...equipmentIds.map(id => ({ type: "equipment" as const, id: Number(id), body: carrier
        ? { status: "DEPLOYED", status_description: description, location_kind: "TECH", tech_id: Number(carrier) }
        : { status: "DEPLOYED", status_description: description, location_kind: "SITE", site_id: site.id } })),
    ], `Allocated to ${site.name}`, () => { setTechIds([]); setEquipmentIds([]); setCarrierChoice(""); setNote(""); });
  };

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Send className="size-4 text-fg-muted" aria-hidden />Allocate</span>}
      description="Pick a site (most urgent first), or click it on the map; then choose techs and equipment.">
      <form onSubmit={submit} className="grid gap-3">
        <div className="grid gap-3 lg:grid-cols-3">
        <Field label="Fiber site" required>
          <Select required value={target} onChange={event => setTarget(event.target.value)}>
            <option value="">Select a site…</option>
            {[...data.sites].sort(byUrgency).map(entry => (
              <option key={entry.id} value={entry.id}>{entry.name} — {priorityText(entry.priority) || SITE_STATUS[entry.status].label}</option>
            ))}
          </Select>
        </Field>
        <Field label={`Techs (${techIds.length})`} hint={onDuty.length ? "On-duty techs; they go en route." : "No techs are on duty."}>
          <SearchableMultiSelect label="Techs" value={techIds} onChange={setTechIds} disabled={!onDuty.length} placeholder="Choose techs"
            options={onDuty.map(tech => ({ value: String(tech.id), label: `${tech.name} · ${personnelStatus(tech.status).label} · ${tech.site_name}` }))} />
        </Field>
        <Field label={`Ready equipment (${equipmentIds.length})`} hint={ready.length ? "Movable equipment marked Ready." : "No equipment is ready."}>
          <SearchableMultiSelect label="Ready equipment" value={equipmentIds} onChange={setEquipmentIds} disabled={!ready.length} placeholder="Choose equipment"
            options={ready.map(item => ({ value: String(item.id), label: `${item.name} · ${CATEGORIES[item.category] ?? item.category} · ${item.location.label}` }))} />
        </Field>
        </div>
        <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)_auto] lg:items-start">
        {equipmentIds.length > 0 && (
          <Field label="Transport">
            <Select value={carrier} onChange={event => setCarrierChoice(event.target.value)}>
              <option value="">Delivered directly to the site</option>
              {data.personnel.filter(tech => techIds.includes(String(tech.id))).map(tech => <option key={tech.id} value={tech.id}>Carried by {tech.name} (follows the tech)</option>)}
            </Select>
          </Field>
        )}
        <Field label="Note" hint="Saved as the equipment's status description." className={equipmentIds.length > 0 ? "" : "lg:col-span-2"}>
          <Input maxLength={4000} value={note} placeholder={site ? `Allocated to ${site.name}` : "Allocated to …"} onChange={event => setNote(event.target.value)} />
        </Field>
        <Button type="submit" variant="primary" icon={Send} loading={pending} disabled={!site || (techIds.length === 0 && equipmentIds.length === 0)} className="lg:mt-[22px]">
          {site ? `Allocate to ${site.name}` : "Allocate"}
        </Button>
        </div>
      </form>
    </Panel>
  );
}

/** "P1 Critical · SLA 15 Minutes", or "" when the site has no priority. */
function priorityText(priority: string | null | undefined) {
  const parsed = sitePriority(priority);
  return parsed ? `${parsed.label}${parsed.sla ? ` · SLA ${parsed.sla}` : ""}` : "";
}

/** The AIOps priority and SLA of a site that is down, as on the AIOps board. */
function PriorityBadge({ priority }: { priority: string | null | undefined }) {
  const parsed = sitePriority(priority);
  return parsed && <Badge tone={parsed.tone}>{priorityText(priority)}</Badge>;
}

/** Who and what is available at a glance, beside the map: techs by status, ready equipment, and deployed equipment. */
function RosterPanel({ data }: { data: ResourceData }) {
  const techs = [...data.personnel].sort((a, b) => TECH_ORDER.indexOf(a.status) - TECH_ORDER.indexOf(b.status) || a.name.localeCompare(b.name));
  const movable = data.equipment.filter(item => !item.is_permanent);
  const ready = movable.filter(item => item.status === "READY");
  const deployed = movable.filter(item => item.status === "DEPLOYED");
  const available = techs.filter(tech => tech.status === "AVAILABLE").length;
  const onDuty = techs.filter(tech => tech.status !== "OFF_DUTY").length;

  return (
    <section aria-label="Roster" style={{ "--map-h": MAP_HEIGHT } as CSSProperties}
      className="flex min-w-0 flex-col border border-line bg-card xl:h-[var(--map-h)]">
      <RosterSection title="Techs" summary={`${available} available · ${onDuty} on duty`} empty="No techs recorded">
        {techs.map(tech => {
          const status = personnelStatus(tech.status);
          return <RosterRow key={tech.id} icon={HardHat} name={tech.name} detail={tech.site_name} title={tech.contact} badge={<Badge tone={status.tone}>{status.label}</Badge>} muted={tech.status === "OFF_DUTY"} />;
        })}
      </RosterSection>
      <RosterSection title="Ready equipment" summary={String(ready.length)} empty="No equipment ready">
        {ready.map(item => <RosterRow key={item.id} icon={Truck} name={item.name} detail={`${CATEGORIES[item.category] ?? item.category} · ${item.location.label}`} />)}
      </RosterSection>
      <RosterSection title="Deployed equipment" summary={String(deployed.length)} empty="No equipment deployed">
        {deployed.map(item => <RosterRow key={item.id} icon={Truck} name={item.name} detail={item.location.label} />)}
      </RosterSection>
    </section>
  );
}

function RosterSection({ title, summary, empty, children }: { title: string; summary: string; empty: string; children: ReactNode[] }) {
  return (
    <div className="flex min-h-0 flex-col border-b border-line last:border-b-0 xl:flex-1">
      <h2 className="flex items-baseline justify-between gap-3 border-b border-line bg-surface-raised/40 px-4 py-2">
        <span className="text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">{title}</span>
        <span className="text-[11px] text-fg-secondary tabular-nums">{summary}</span>
      </h2>
      {children.length === 0
        ? <p className="px-4 py-3 text-[11px] text-fg-muted">{empty}</p>
        : <ul className="max-h-64 divide-y divide-line overflow-y-auto xl:max-h-none xl:flex-1">{children}</ul>}
    </div>
  );
}

function RosterRow({ icon: Icon, name, detail, title, badge, muted = false }: {
  icon: LucideIcon; name: string; detail: string; title?: string; badge?: ReactNode; muted?: boolean;
}) {
  return (
    <li title={title} className={cx("flex items-center gap-3 px-4 py-2", muted && "opacity-60")}>
      <Icon className="size-4 shrink-0 text-fg-muted" aria-hidden />
      <span className="min-w-0 flex-1">
        <span className="block truncate text-xs font-semibold text-fg">{name}</span>
        <span className="block truncate text-[11px] text-fg-muted">{detail}</span>
      </span>
      {badge}
    </li>
  );
}

/** One tech or equipment line at a site: name, status, a note, and an action menu. */
function AssignmentRow({ icon: Icon, name, title, status, tone, note, actions, disabled }: {
  icon: LucideIcon; name: string; title?: string; status: string; tone: Tone; note: string; actions: Action[]; disabled: boolean;
}) {
  return (
    <div title={title} className="flex items-center gap-3 px-4 py-2.5">
      <Icon className="size-4 shrink-0 text-fg-muted" aria-hidden />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2"><span className="text-xs font-semibold text-fg">{name}</span><Badge tone={tone}>{status}</Badge></div>
        {note && <p className="mt-0.5 text-[11px] text-fg-muted">{note}</p>}
      </div>
      {actions.length > 0 && <RowMenu label={`Update ${name}`} actions={actions} disabled={disabled} />}
    </div>
  );
}

/** "⋯" button with a small action menu. Escape, an outside click, or choosing an action closes it. */
function RowMenu({ label, actions, disabled }: { label: string; actions: Action[]; disabled: boolean }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (event: MouseEvent) => { if (!ref.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    ref.current?.querySelector<HTMLButtonElement>("[role=menuitem]")?.focus();
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  return (
    <div ref={ref} className="relative shrink-0"
      onKeyDown={event => { if (event.key === "Escape" && open) { event.stopPropagation(); setOpen(false); ref.current?.querySelector("button")?.focus(); } }}>
      <Button size="icon-sm" variant="ghost" icon={MoreHorizontal} aria-label={label} aria-haspopup="menu" aria-expanded={open} disabled={disabled} onClick={() => setOpen(current => !current)} />
      {open && (
        <div role="menu" aria-label={label} className="absolute top-full right-0 z-30 mt-1 grid min-w-56 border border-line bg-card p-1 shadow-lg">
          {actions.map(([text, action]) => (
            <button key={text} type="button" role="menuitem" onClick={() => { setOpen(false); action(); }}
              className="rounded-sm px-2.5 py-1.5 text-left text-xs text-fg hover:bg-surface-raised focus-visible:bg-surface-raised">{text}</button>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * Preparedness at a glance. Readiness = (Ready movable equipment + Available techs) / (all movable equipment +
 * techs not off duty); permanently installed equipment belongs to its site and is left out.
 */
function Preparedness({ data }: { data: ResourceData }) {
  const { sites, equipment, personnel } = data;
  const movable = equipment.filter(item => !item.is_permanent);
  const onDuty = personnel.filter(tech => tech.status !== "OFF_DUTY");
  const count = <T,>(list: T[], test: (item: T) => boolean) => list.filter(test).length;
  const readyItems = count(movable, item => item.status === "READY");
  const availableTechs = count(onDuty, tech => tech.status === "AVAILABLE");
  const pool = movable.length + onDuty.length;
  const readiness = pool ? Math.round(100 * (readyItems + availableTechs) / pool) : 0;
  const generators = movable.filter(item => item.category === "MOBILE_GENERATOR");
  const deployed = movable.filter(item => item.status === "DEPLOYED");
  const covered = new Set([...personnel.map(personnelSiteId), ...movable.map(equipmentSiteId)].filter((id): id is number => id != null));
  const down = sites.filter(site => site.status !== "up");
  const dash = data.loading;

  const figures: { label: string; value: string; hint: string; tone: Tone; icon: LucideIcon; title?: string }[] = [
    { label: "Readiness", value: pool ? `${readiness}%` : "—", icon: Gauge, hint: `${readyItems + availableTechs} of ${pool} ready or available`,
      tone: !pool ? "neutral" : readiness >= 60 ? "success" : readiness >= 30 ? "alert" : "danger",
      title: "Ready movable equipment plus available techs, out of all movable equipment and on-duty techs" },
    { label: "Generators ready", value: `${count(generators, g => g.status === "READY")} / ${generators.length}`, icon: Activity, tone: "neutral",
      hint: `${count(generators, g => g.status === "DEPLOYED")} deployed · ${count(generators, g => g.status === "MAINTENANCE" || g.status === "NOT_READY")} unavailable` },
    { label: "Techs available", value: `${availableTechs} / ${onDuty.length}`, icon: HardHat, tone: "neutral",
      hint: `${count(onDuty, t => t.status === "EN_ROUTE")} en route · ${count(onDuty, t => t.status === "ON_SITE")} on site · ${count(onDuty, t => t.status === "RETURNING")} returning` },
    { label: "Fiber sites down", value: `${down.length} / ${sites.length}`, icon: TriangleAlert, tone: down.length ? "danger" : "neutral",
      hint: `${count(down, site => (sitePriority(site.priority)?.tier ?? 9) <= 2)} P1/P2 · ${count(down, site => !covered.has(site.id))} with no resources` },
    { label: "Equipment deployed", value: String(deployed.length), icon: Truck, tone: "neutral",
      hint: `Across ${new Set(deployed.map(equipmentSiteId).filter(id => id != null)).size} site(s)` },
  ];

  return (
    <section aria-label="Preparedness" className="grid grid-cols-2 gap-px border border-line bg-line sm:grid-cols-3 xl:grid-cols-5">
      {figures.map(figure => (
        <div key={figure.label} title={figure.title} className="flex items-start justify-between gap-3 bg-card px-5 py-4">
          <Stat label={figure.label} value={dash ? "—" : figure.value} hint={dash ? undefined : figure.hint} tone={figure.tone} />
          <figure.icon className="size-5 shrink-0 text-fg-muted" strokeWidth={1.6} aria-hidden />
        </div>
      ))}
    </section>
  );
}
