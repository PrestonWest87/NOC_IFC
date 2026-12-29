import { useMemo, useState, type CSSProperties, type FormEvent, type ReactNode } from "react";
import { Menu, MenuButton, MenuItem, MenuItems } from "@headlessui/react";
import { ScatterplotLayer } from "@deck.gl/layers";
import type { MapViewState, PickingInfo } from "@deck.gl/core";
import "maplibre-gl/dist/maplibre-gl.css";
import { Activity, Check, CheckCircle2, ChevronDown, Gauge, HardHat, MapPin, MoreHorizontal, Send, Truck, type LucideIcon } from "lucide-react";
import { ConusMap } from "../../components/ConusMap";
import { MapContainer } from "../../components/MapContainer";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { Dialog } from "../../components/ui/Dialog";
import { EmptyState, Stat } from "../../components/ui/Data";
import { Field, Input, Select, Textarea } from "../../components/ui/Form";
import type { Tone } from "../../components/ui/tones";
import { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import { chicagoDateTimeInputs, formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import {
  EQUIPMENT_STATUSES, PERSONNEL_STATUSES, SITE_STATUS, byUrgency, formatOffDutyUntil, readinessTone, equipmentSiteId, equipmentStatus, personnelSiteId, personnelStatus,
  scoreLabel, statusAllowed, techContact, useAssign, useReadiness, useResourceRules, useSetSiteStatus,
  type Assignment, type Equipment, type Personnel, type ReadinessScore, type ResourceData, type ResourceRules, type ResourceSite, type SiteStatus,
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
  const [managing, setManaging] = useState<number | null>(null);
  const [hover, setHover] = useState<{ x: number; y: number; lines: string[] } | null>(null);
  const [statusChange, setStatusChange] = useState<{ item: Equipment; status: string } | null>(null);
  const assign = useAssign();
  const rules = useResourceRules();

  const siteName = (id: number) => sites.find(site => site.id === id)?.name ?? `Site ${id}`;
  // Resources at each fiber site; permanently installed equipment is part of the site, not an assignment.
  const assignments = useMemo(() => {
    const bySite = new Map<number, SiteResources>();
    const at = (id: number) => bySite.get(id) ?? bySite.set(id, { techs: [], items: [] }).get(id)!;
    personnel.forEach(tech => { const id = personnelSiteId(tech); if (id != null) at(id).techs.push(tech); });
    equipment.forEach(item => { const id = equipmentSiteId(item); if (id != null && !item.is_permanent) at(id).items.push(item); });
    const site = (id: number): ResourceSite => sites.find(entry => entry.id === id) ?? { id, name: `Site ${id}`, status: "GOOD" } as ResourceSite;
    return [...bySite.entries()].sort(([a], [b]) => byUrgency(site(a), site(b)));
  }, [personnel, equipment, sites]);
  const resourcesAt = (id: number): SiteResources => assignments.find(([siteId]) => siteId === id)?.[1] ?? { techs: [], items: [] };

  const run = (changes: Assignment[], text: string, after?: () => void) => assign.mutate(changes, {
    onSuccess: () => { toast({ tone: "success", title: text }); after?.(); },
    onError: error => toast({ tone: "danger", title: "Assignment not saved", message: getApiErrorMessage(error, "The assignment could not be saved.") }),
  });

  // Close-out actions. Equipment carried by a tech follows the tech, so moving the tech moves it too.
  // ponytail: returned equipment comes back READY; whether it should go to MAINTENANCE for a check first is still open.
  const carriedBy = (tech: Personnel) => equipment.filter(item => item.location.tech_id === tech.id);
  const returnItem = (item: Equipment, from: string): Assignment =>
    ({ type: "equipment", id: item.id, body: { status: "READY", status_description: `Returned to ${home} from ${from}`, location_kind: "CAMPUS" } });
  const leaveItem = (item: Equipment, siteId: number, text: string): Assignment =>
    ({ type: "equipment", id: item.id, body: { status: "DEPLOYED", status_description: text, location_kind: "SITE", site_id: siteId } });
  const techTo = (tech: Personnel, status: string, siteId: number): Assignment =>
    ({ type: "personnel", id: tech.id, body: { status, site_kind: "SITE", site_id: siteId } });
  const arrived = (tech: Personnel, siteId: number) => run([techTo(tech, "COMMITTED", siteId)], `${tech.name} is committed at ${siteName(siteId)}`);
  const headingBack = (tech: Personnel, siteId: number, name: string, leaveEquipment: boolean) => run([
    ...(leaveEquipment ? carriedBy(tech).map(item => leaveItem(item, siteId, `Left at ${name} by ${tech.name}`)) : []),
    techTo(tech, "AVAILABLE", siteId),
  ], `${tech.name} is heading back${leaveEquipment && carriedBy(tech).length ? "; equipment left at site" : ""}`);
  const backAtBase = (tech: Personnel, from: string) => run([
    ...carriedBy(tech).map(item => returnItem(item, from)),
    { type: "personnel", id: tech.id, body: { status: "AVAILABLE", site_kind: "CAMPUS" } },
  ], `${tech.name} is back at ${home}`);
  const clearSite = (siteId: number, name: string, techs: Personnel[]) => run(
    techs.filter(tech => tech.status !== "AVAILABLE").map(tech => techTo(tech, "AVAILABLE", siteId)),
    `${name} cleared: techs marked available; equipment left there stays deployed until picked up`);
  const assignToTech = (item: Equipment, tech: Personnel) => run([{ type: "equipment", id: item.id,
    body: { status: "DEPLOYED", status_description: `Picked up by ${tech.name}`, location_kind: "TECH", tech_id: tech.id } }], `${item.name} assigned to ${tech.name}`);
  const unassignFromTech = (item: Equipment) => {
    const techName = item.location.tech_name ?? "technician";
    const siteId = item.location.site_kind === "SITE" ? item.location.site_id : null;
    if (siteId != null) {
      const name = item.location.site_name ?? siteName(siteId);
      return run([{ type: "equipment", id: item.id, body: {
        status: item.status, status_description: `Left at ${name} by ${techName}`, location_kind: "SITE", site_id: siteId,
      } }], `${item.name} unassigned from ${techName}; left at ${name}`);
    }
    return run([returnItem(item, techName)], `${item.name} returned to ${home}`);
  };
  const setEquipmentStatus = (item: Equipment, status: string, reason: string, after?: () => void) => run([{
    type: "equipment", id: item.id, body: {
      status, status_description: reason, location_kind: item.location.kind,
      site_id: item.location.kind === "SITE" ? item.location.site_id : null,
      tech_id: item.location.kind === "TECH" ? item.location.tech_id : null,
    },
  }], `${item.name}: ${equipmentStatus(status).label}`, after);
  // Ready needs no reason; any other status asks for one, since the item's old reason described its old status.
  const statusActions = (item: Equipment): Action[] => Object.entries(EQUIPMENT_STATUSES)
    .filter(([status]) => status !== item.status && statusAllowed(rules, status, item.location.kind, item.is_permanent))
    .map(([status, { label }]) => [`Set ${label.toLowerCase()}`,
      () => status === "READY" ? setEquipmentStatus(item, status, "") : setStatusChange({ item, status })] as Action);

  /** Rows for the techs and equipment at one site, with their action menus; shared by the cards and the site dialog. */
  const siteRows = (id: number, { techs, items }: SiteResources, installed: Equipment[] = []) => {
    const name = siteName(id);
    const present = techs;
    return [
      ...techs.map(tech => {
        const carrying = carriedBy(tech);
        const actions: Action[] = [
          ...(tech.status === "EN_ROUTE" ? [["Arrived", () => arrived(tech, id)] as Action] : []),
          ...(tech.status === "AVAILABLE" ? [] : carrying.length
            ? [["Heading back, leave equipment", () => headingBack(tech, id, name, true)], ["Heading back, take equipment", () => headingBack(tech, id, name, false)]] as Action[]
            : [["Heading back", () => headingBack(tech, id, name, false)]] as Action[]),
          ["Back at base", () => backAtBase(tech, name)],
        ];
        const status = personnelStatus(tech.status);
        return <AssignmentRow key={`t${tech.id}`} icon={HardHat} name={tech.name} title={techContact(tech)} status={status.label} tone={status.tone}
          note={[
            carrying.length ? `Carrying ${carrying.map(item => item.name).join(", ")}` : "",
            tech.status === "OFF_DUTY" && tech.off_duty_until ? `Back ${formatOffDutyUntil(tech.off_duty_until)}` : "",
          ].filter(Boolean).join(" · ")} actions={canAllocate ? actions : []} disabled={assign.isPending} />;
      }),
      ...items.map(item => {
        const actions: Action[] = [
          ...statusActions(item),
          ...(item.location.kind === "TECH" ? [["Leave at site", () => run([leaveItem(item, id, `Left at ${name}`)], `${item.name} left at ${name}`)] as Action] : []),
          ...(item.location.kind === "SITE" ? present.map(tech => [`Pick up with ${tech.name}`, () => assignToTech(item, tech)] as Action) : []),
          ["Return to base", () => run([returnItem(item, name)], `${item.name} returned to ${home}`)],
        ];
        const status = equipmentStatus(item.status);
        return <AssignmentRow key={`e${item.id}`} icon={Truck} name={item.name} status={status.label} tone={status.tone}
          note={item.location.kind === "TECH" ? `With ${item.location.tech_name}` : present.length ? "" : "Awaiting pickup"}
          actions={canAllocate ? actions : []} disabled={assign.isPending} />;
      }),
      ...installed.map(item => {
        const status = equipmentStatus(item.status);
        return <AssignmentRow key={`i${item.id}`} icon={Truck} name={item.name} status={status.label} tone={status.tone}
          note="Permanent install" actions={canAllocate ? statusActions(item) : []} disabled={assign.isPending} />;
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
        getRadius: site => site.status === "GOOD" ? 2000 : 4000, radiusMinPixels: 4, radiusMaxPixels: 15,
        getLineColor: [255, 255, 255, 220], getLineWidth: 1, lineWidthUnits: "pixels",
      }),
      // Orange ring: resources assigned here.
      new ScatterplotLayer<ResourceSite>({
        id: "resource-assigned", data: placed.filter(site => staffed.has(site.id)), stroked: true, filled: false,
        getPosition: site => [site.lon!, site.lat!], getRadius: 6500, radiusMinPixels: 9, radiusMaxPixels: 22,
        getLineColor: [249, 115, 22, 255], getLineWidth: 3, lineWidthUnits: "pixels",
      }),
    ];
  }, [sites, assignments]);

  const onHover = (info: PickingInfo<ResourceSite>) => {
    const site = info.object;
    if (!site || info.layer?.id !== "resource-sites") { setHover(null); return; }
    const here = resourcesAt(site.id);
    const installed = equipment.filter(item => item.is_permanent && equipmentSiteId(item) === site.id);
    setHover({ x: info.x, y: info.y, lines: [
      site.name, SITE_STATUS[site.status].label, site.status_note ? `Comment: ${site.status_note}` : "",
      here.techs.length ? `Techs: ${here.techs.map(tech => `${tech.name} (${personnelStatus(tech.status).label}${tech.off_duty_until ? ` until ${formatOffDutyUntil(tech.off_duty_until)}` : ""})`).join(", ")}` : "",
      installed.length ? `Permanent installs: ${installed.map(item => `${item.name} (${equipmentStatus(item.status).label})`).join(", ")}` : "",
      here.items.length ? `Equipment: ${here.items.map(item => `${item.name} (${equipmentStatus(item.status).label})`).join(", ")}` : "",
      "Click to manage this site",
    ].filter(Boolean) });
  };

  return (
    <div className="grid gap-5">
      <Preparedness data={data} />
      {data.failed && <Notice tone="danger">{getApiErrorMessage(data.failed.error, "Resource data could not be loaded.")}</Notice>}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="relative min-w-0">
          <MapContainer height={MAP_HEIGHT} weather>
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
            </div>
          </MapContainer>
        </div>

        <RosterPanel data={data} canAllocate={canAllocate} assignEquipment={assignToTech} unassignEquipment={unassignFromTech} pending={assign.isPending} />
      </div>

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
                // A good site that still has resources is ready to clear.
                const cleared = site?.status === "GOOD";
                const needsClear = here.techs.some(tech => tech.status !== "AVAILABLE");
                return (
                  <section key={id} aria-label={siteName(id)} className={cx("border bg-card", cleared ? "border-accent-green/60" : "border-line")}>
                    <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
                      <button type="button" onClick={() => setManaging(id)} className="min-w-0 truncate text-left text-xs font-semibold text-fg hover:text-accent-cyan">{siteName(id)}</button>
                      {site && <Badge tone={SITE_STATUS[site.status].tone}>{SITE_STATUS[site.status].label}</Badge>}
                      {canAllocate && needsClear && (
                        <Button size="sm" variant="ghost" icon={CheckCircle2} disabled={assign.isPending} onClick={() => clearSite(id, siteName(id), here.techs)} className="ml-auto"
                          title="Mark every tech here available; equipment left at the site stays deployed until picked up">Clear site</Button>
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
        const installed = equipment.filter(item => item.is_permanent && equipmentSiteId(item) === managing);
        const needsClear = here.techs.some(tech => tech.status !== "AVAILABLE");
        return (
          <Dialog open onClose={() => setManaging(null)} title={site.name} size={canAllocate ? "lg" : "md"}
            description={[site.loc_type, site.status_updated_by && `Status set by ${site.status_updated_by}${site.status_updated_at ? ` · ${formatInChicago(site.status_updated_at)}` : ""}`].filter(Boolean).join(" · ")}
            footer={canAllocate && needsClear && <Button icon={CheckCircle2} disabled={assign.isPending} onClick={() => clearSite(managing, site.name, here.techs)}>Clear site</Button>}>
            <div className="grid gap-4">
              <SiteStatusPicker key={[site.status, site.manual_status, site.status_note, site.status_updated_at].join("|")} site={site} canSet={canAllocate} degrading={[...installed, ...here.items].filter(item => degrades(rules, item))} />
              <div>
                <h3 className="mb-1 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Resources here</h3>
                {here.techs.length + here.items.length + installed.length === 0
                  ? <p className="py-3 text-xs text-fg-muted">No techs or equipment are assigned to this site.</p>
                  : <div className="divide-y divide-line border-t border-line">{siteRows(managing, here, installed)}</div>}
              </div>
              {canAllocate && (
                <div className="border-t border-line pt-4">
                  <h3 className="mb-2 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Allocate to this site</h3>
                  <AllocateForm data={data} target={String(managing)} assign={run} pending={assign.isPending} onAllocated={() => setManaging(null)} />
                </div>
              )}
            </div>
          </Dialog>
        );
      })()}
      {statusChange && <StatusReasonDialog {...statusChange} pending={assign.isPending} onClose={() => setStatusChange(null)}
        onSave={reason => setEquipmentStatus(statusChange.item, statusChange.status, reason, () => setStatusChange(null))} />}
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

type AllocateProps = {
  data: ResourceData; target: string;
  assign: (changes: Assignment[], text: string, after?: () => void) => void; pending: boolean;
  /** Runs after a successful allocation only (the site dialog closes itself). */
  onAllocated?: () => void;
};

/** Send selected techs (en route) and ready equipment (deployed, direct or carried by a selected tech) to a fiber site. */
function AllocateForm({ data, target, assign, pending, onAllocated }: AllocateProps) {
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
    ], `Allocated to ${site.name}`, () => { setTechIds([]); setEquipmentIds([]); setCarrierChoice(""); setNote(""); onAllocated?.(); });
  };

  return (
      <form onSubmit={submit} className="grid gap-3">
        <div className="grid gap-3">
        <Field label={`Techs (${techIds.length})`} hint={onDuty.length ? "On-duty techs; they go en route." : "No techs are on duty."}>
          <SearchableMultiSelect label="Techs" value={techIds} onChange={setTechIds} disabled={!onDuty.length} placeholder="Choose techs"
            options={onDuty.map(tech => ({ value: String(tech.id), label: `${tech.name} · ${personnelStatus(tech.status).label} · ${tech.site_name}` }))} />
        </Field>
        <Field label={`Ready equipment (${equipmentIds.length})`} hint={ready.length ? "Movable equipment marked Ready." : "No equipment is ready."}>
          <SearchableMultiSelect label="Ready equipment" value={equipmentIds} onChange={setEquipmentIds} disabled={!ready.length} placeholder="Choose equipment"
            options={ready.map(item => ({ value: String(item.id), label: `${item.name} · ${data.categoryLabels[item.category] ?? item.category} · ${item.location.label}` }))} />
        </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
        {equipmentIds.length > 0 && (
          <Field label="Transport">
            <Select value={carrier} onChange={event => setCarrierChoice(event.target.value)}>
              <option value="">Delivered directly to the site</option>
              {data.personnel.filter(tech => techIds.includes(String(tech.id))).map(tech => <option key={tech.id} value={tech.id}>Carried by {tech.name} (follows the tech)</option>)}
            </Select>
          </Field>
        )}
        <Field label="Note" hint="Saved as the equipment's status description." className={equipmentIds.length > 0 ? "" : "sm:col-span-2"}>
          <Input maxLength={4000} value={note} placeholder={site ? `Allocated to ${site.name}` : "Allocated to …"} onChange={event => setNote(event.target.value)} />
        </Field>
        <Button type="submit" variant="primary" icon={Send} loading={pending} disabled={!site || (techIds.length === 0 && equipmentIds.length === 0)}
          className="justify-self-start sm:col-span-2">
          {site ? `Allocate to ${site.name}` : "Allocate"}
        </Button>
        </div>
      </form>
  );
}

/** Asks why an item is getting a status other than Ready; the server requires that reason. */
function StatusReasonDialog({ item, status, pending, onClose, onSave }: {
  item: Equipment; status: string; pending: boolean; onClose: () => void; onSave: (reason: string) => void;
}) {
  const [reason, setReason] = useState("");
  const label = equipmentStatus(status).label;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (reason.trim()) onSave(reason.trim());
  };
  return (
    <Dialog open onClose={onClose} title={`Set ${item.name} to ${label}`} description={item.status_description ? `Current reason: ${item.status_description}` : undefined}>
      <form onSubmit={submit} className="grid gap-4">
        <Field label="Reason" required hint="Saved as the equipment's status description.">
          <Textarea autoFocus rows={3} maxLength={4000} value={reason} onChange={event => setReason(event.target.value)} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" icon={Check} disabled={!reason.trim() || pending}>Set {label.toLowerCase()}</Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Whether this item degrades the site it is at, by the server's rules. */
const degrades = (rules: ResourceRules | undefined, item: Equipment) =>
  !!rules && (item.is_permanent ? rules.degrading_install_statuses : rules.degrading_movable_statuses).includes(item.status);

/**
 * The site's status and why. Allocators set the operator's status with an optional comment (for example, degraded for a
 * reason outside our equipment); the site shows the more severe of that and what its equipment implies.
 */
/** Site statuses, most severe first. */
const SITE_ORDER = Object.keys(SITE_STATUS) as SiteStatus[];

function SiteStatusPicker({ site, canSet, degrading }: { site: ResourceSite; canSet: boolean; degrading: Equipment[] }) {
  const setStatus = useSetSiteStatus();
  const rules = useResourceRules();
  // The buttons show the site's status; equipment can hold it worse than the allocator's, so milder choices are disabled.
  const [status, setChoice] = useState<SiteStatus>(site.status);
  const [note, setNote] = useState(site.status_note ?? "");
  const current = SITE_STATUS[site.status];
  const changed = status !== site.status || note.trim() !== (site.status_note ?? "");
  const held = site.equipment_status !== "GOOD";
  const severity = (value: SiteStatus) => SITE_ORDER.indexOf(value);
  const equipmentNote = held && (
    <p className="text-[11px] text-fg-secondary">
      Equipment here keeps this site {SITE_STATUS[site.equipment_status].label.replace("Site ", "")} or worse until it is fixed:{" "}
      {degrading.map(item => `${item.name} (${[equipmentStatus(item.status).label, item.status_description].filter(Boolean).join(": ")})`).join("; ")}.
    </p>
  );
  const save = (event: FormEvent) => {
    event.preventDefault();
    setStatus.mutate({ id: site.id, status, note: note.trim() });
  };
  if (!canSet) return (
    <div className="grid gap-1">
      <div><Badge tone={current.tone}>{current.label}</Badge></div>
      {site.status_note && <p className="text-xs text-fg-secondary">{site.status_note}</p>}
      {equipmentNote}
    </div>
  );
  return (
    <form onSubmit={save} className="grid gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-fg-muted">Shows</span><Badge tone={current.tone}>{current.label}</Badge>
      </div>
      {equipmentNote}
      <div role="radiogroup" aria-label="Operator status" className="flex flex-wrap gap-2">
        {(Object.entries(SITE_STATUS) as [SiteStatus, typeof current][]).map(([value, { label, swatch }]) => (
          <Button key={value} type="button" size="sm" role="radio" aria-checked={status === value} variant={status === value ? "primary" : "secondary"}
            disabled={setStatus.isPending || severity(value) > severity(site.equipment_status)} onClick={() => setChoice(value)}>
            <span className="size-2.5 rounded-full border border-white/70" style={{ background: swatch }} aria-hidden />{label}
          </Button>
        ))}
      </div>
      <Field label="Comment" hint="Optional: why the site has this status, such as a cause outside our equipment.">
        <Textarea rows={2} maxLength={rules?.max_site_note_length ?? 500} value={note} onChange={event => setNote(event.target.value)} className="min-h-0" />
      </Field>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" size="sm" icon={Check} disabled={!changed || setStatus.isPending}>Save status</Button>
        {/* While equipment holds the site, Site good is disabled, so this is how an allocator's own status is cleared. */}
        {held && site.manual_status !== "GOOD" && (
          <Button size="sm" variant="ghost" disabled={setStatus.isPending} onClick={() => setStatus.mutate({ id: site.id, status: "GOOD", note: "" })}>
            Clear allocator status ({SITE_STATUS[site.manual_status].label.toLowerCase()})
          </Button>
        )}
      </div>
    </form>
  );
}

/** Who and what is available at a glance, beside the map: techs by status, ready equipment, and deployed equipment. */
function RosterPanel({ data, canAllocate, assignEquipment, unassignEquipment, pending }: {
  data: ResourceData; canAllocate: boolean; assignEquipment: (item: Equipment, tech: Personnel) => void;
  unassignEquipment: (item: Equipment) => void; pending: boolean;
}) {
  const techs = [...data.personnel].sort((a, b) => TECH_ORDER.indexOf(a.status) - TECH_ORDER.indexOf(b.status) || a.name.localeCompare(b.name));
  const movable = data.equipment.filter(item => !item.is_permanent);
  const ready = movable.filter(item => item.status === "READY");
  const deployed = movable.filter(item => item.status === "DEPLOYED");
  const available = techs.filter(tech => tech.status === "AVAILABLE").length;
  const onDutyTechs = techs.filter(tech => tech.status !== "OFF_DUTY");
  const onDuty = onDutyTechs.length;

  return (
    <section aria-label="Roster" style={{ "--map-h": MAP_HEIGHT } as CSSProperties}
      className="flex min-w-0 flex-col border border-line bg-card xl:h-[var(--map-h)]">
      <RosterSection title="Techs" summary={`${available} available · ${onDuty} on duty`} empty="No techs recorded">
        {techs.map(tech => {
          const status = personnelStatus(tech.status);
          const detail = [
            tech.site_name,
            tech.status === "OFF_DUTY" && tech.off_duty_until ? `Back ${formatOffDutyUntil(tech.off_duty_until)}` : "",
          ].filter(Boolean).join(" · ");
          return <RosterRow key={tech.id} icon={HardHat} name={tech.name} detail={detail} title={techContact(tech)} muted={tech.status === "OFF_DUTY"}
            badge={canAllocate
              ? <div className="flex shrink-0 items-center gap-1">
                <TechLocationMenu tech={tech} sites={data.sites} home={data.home} />
                <TechStatusMenu tech={tech} />
              </div>
              : <Badge tone={status.tone}>{status.label}</Badge>} />;
        })}
      </RosterSection>
      <RosterSection title="Ready equipment" summary={String(ready.length)} empty="No equipment ready">
        {ready.map(item => <EquipmentAssignRow key={item.id} item={item} detail={`${data.categoryLabels[item.category] ?? item.category} · ${item.location.label}`}
          canAssign={canAllocate} techs={onDutyTechs} pending={pending} home={data.home} onAssign={assignEquipment} onUnassign={unassignEquipment} />)}
      </RosterSection>
      <RosterSection title="Deployed equipment" summary={String(deployed.length)} empty="No equipment deployed">
        {deployed.map(item => <EquipmentAssignRow key={item.id} item={item} detail={item.location.label}
          canAssign={canAllocate} techs={onDutyTechs} pending={pending} home={data.home} onAssign={assignEquipment} onUnassign={unassignEquipment} />)}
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

function EquipmentAssignRow({ item, detail, canAssign, techs, pending, home, onAssign, onUnassign }: {
  item: Equipment; detail: string; canAssign: boolean; techs: Personnel[]; pending: boolean; home: string;
  onAssign: (item: Equipment, tech: Personnel) => void;
  onUnassign: (item: Equipment) => void;
}) {
  if (!canAssign) return <RosterRow icon={Truck} name={item.name} detail={detail} />;
  const assignedTechId = item.location.kind === "TECH" ? item.location.tech_id : null;
  const techName = item.location.tech_name ?? "technician";
  const leaveAtSite = item.location.site_kind === "SITE" && item.location.site_id != null;
  return (
    <li>
      <Menu>
        <MenuButton disabled={pending || (!techs.length && item.location.kind !== "TECH")}
          title={techs.length ? "Assign to an on-duty tech" : item.location.kind === "TECH" ? `Unassign from ${techName}` : "No techs on duty"}
          aria-label={item.location.kind === "TECH" ? `${item.name}: manage assignment for ${techName}` : `Assign ${item.name} to a technician`}
          className="flex w-full items-center gap-3 px-4 py-2 text-left outline-offset-2 hover:bg-surface-raised disabled:cursor-not-allowed disabled:opacity-60">
          <Truck className="size-4 shrink-0 text-fg-muted" aria-hidden />
          <span className="min-w-0 flex-1">
            <span className="block truncate text-xs font-semibold text-fg">{item.name}</span>
            <span className="block truncate text-[11px] text-fg-muted">{detail}</span>
          </span>
          <ChevronDown className="size-3 shrink-0 text-fg-muted" aria-hidden />
        </MenuButton>
        <MenuItems anchor={{ to: "bottom end", gap: 4 }} transition
          className="z-[1200] grid max-h-64 min-w-56 overflow-y-auto border border-line bg-card p-1 shadow-lg transition duration-100 ease-out focus:outline-none data-closed:opacity-0">
          {item.location.kind === "TECH" && (
            <MenuItem>
              <button type="button" disabled={pending} onClick={() => onUnassign(item)}
                className="flex w-full items-center justify-between gap-3 rounded-sm px-2.5 py-1.5 text-left text-xs text-fg data-focus:bg-surface-raised disabled:opacity-60">
                <span className="min-w-0">
                  <span className="block truncate font-medium">Unassign from {techName}</span>
                  <span className="block truncate text-[10px] text-fg-muted">{leaveAtSite ? `Leave at ${item.location.site_name ?? "current site"}` : `Return to ${home}`}</span>
                </span>
              </button>
            </MenuItem>
          )}
          {techs.map(tech => {
            const assigned = assignedTechId === tech.id;
            const status = personnelStatus(tech.status);
            return (
              <MenuItem key={tech.id}>
                <button type="button" disabled={pending || assigned} onClick={() => onAssign(item, tech)}
                  className="flex w-full items-center justify-between gap-3 rounded-sm px-2.5 py-1.5 text-left text-xs text-fg data-focus:bg-surface-raised disabled:opacity-60">
                  <span className="min-w-0">
                    <span className="block truncate font-medium">{tech.name}</span>
                    <span className="block truncate text-[10px] text-fg-muted">{status.label} · {tech.site_name}</span>
                  </span>
                  {assigned && <Check className="size-3.5 shrink-0 text-accent-cyan" aria-hidden />}
                </button>
              </MenuItem>
            );
          })}
        </MenuItems>
      </Menu>
    </li>
  );
}

/** Changes the tech's location from the roster without changing status; equipment they carry follows them. */
function TechLocationMenu({ tech, sites, home }: { tech: Personnel; sites: ResourceSite[]; home: string }) {
  const assign = useAssign();
  const locations = [
    { siteKind: "CAMPUS", siteId: null as number | null, label: `Home base (${home})` },
    { siteKind: "REMOTE", siteId: null as number | null, label: "Remote" },
    ...[...sites].sort((a, b) => a.name.localeCompare(b.name)).map(site => ({
      siteKind: "SITE",
      siteId: site.id,
      label: site.name,
    })),
  ];
  const isCurrent = (location: typeof locations[number]) =>
    tech.site_kind === location.siteKind && (location.siteKind !== "SITE" || tech.site_id === location.siteId);

  return (
    <Menu>
      <MenuButton disabled={assign.isPending} title={`Change ${tech.name}'s location`}
        aria-label={`${tech.name}: current location ${tech.site_name}. Change location`}
        className="inline-flex shrink-0 items-center gap-1 rounded-sm border border-line px-1.5 py-1 text-[10px] text-fg-secondary outline-offset-2 hover:bg-surface-raised disabled:cursor-wait disabled:opacity-60">
        <MapPin className="size-3" aria-hidden />
        <span>Move</span>
        <ChevronDown className="size-3 text-fg-muted" aria-hidden />
      </MenuButton>
      <MenuItems anchor={{ to: "bottom end", gap: 4 }} transition
        className="z-[1200] grid max-h-72 min-w-56 overflow-y-auto border border-line bg-card p-1 shadow-lg transition duration-100 ease-out focus:outline-none data-closed:opacity-0">
        <p className="px-2.5 py-1.5 text-[10px] text-fg-muted">Set location · carried equipment follows</p>
        {locations.map(location => {
          const current = isCurrent(location);
          return (
            <MenuItem key={`${location.siteKind}:${location.siteId ?? ""}`}>
              <button type="button" disabled={assign.isPending || current} aria-pressed={current}
                onClick={() => assign.mutate(
                  [{
                    type: "personnel",
                    id: tech.id,
                    body: {
                      status: tech.status,
                      site_kind: location.siteKind,
                      site_id: location.siteKind === "SITE" ? location.siteId : null,
                    },
                  }],
                  {
                    onSuccess: () => toast({ tone: "success", title: `${tech.name} moved to ${location.label}` }),
                    onError: error => toast({ tone: "danger", title: "Location not saved", message: getApiErrorMessage(error, "The tech's location could not be changed.") }),
                  },
                )}
                className="flex w-full items-center justify-between gap-3 rounded-sm px-2.5 py-1.5 text-left text-xs text-fg data-focus:bg-surface-raised disabled:cursor-default disabled:opacity-60">
                <span className="truncate">{location.label}</span>
                {current && <Check className="size-3.5 shrink-0 text-accent-cyan" aria-hidden />}
              </button>
            </MenuItem>
          );
        })}
      </MenuItems>
    </Menu>
  );
}

/**
 * A tech's status badge that opens a status menu. Only the status changes; the tech stays where they are
 * (moving between sites and the home base, and carried equipment, stay with the site actions).
 */
function TechStatusMenu({ tech }: { tech: Personnel }) {
  const assign = useAssign();
  const [offDutyDialog, setOffDutyDialog] = useState(false);
  const [offDutyDate, setOffDutyDate] = useState("");
  const [offDutyTime, setOffDutyTime] = useState("");
  const [offDutyError, setOffDutyError] = useState("");
  const current = personnelStatus(tech.status);
  const minimumCentral = chicagoDateTimeInputs(new Date(Date.now() + 60_000));
  const setStatus = (status: string, offDutyUntil?: string | null) => assign.mutate(
    [{
      type: "personnel",
      id: tech.id,
      body: {
        status,
        site_kind: tech.site_kind,
        site_id: tech.site_id,
        ...(offDutyUntil !== undefined ? { off_duty_until: offDutyUntil } : {}),
      },
    }],
    {
      onSuccess: () => {
        setOffDutyDialog(false);
        toast({ tone: "success", title: `${tech.name} is ${personnelStatus(status).label.toLowerCase()}` });
      },
      onError: error => toast({ tone: "danger", title: "Status not saved", message: getApiErrorMessage(error, "The tech's status could not be saved.") }),
    });
  const chooseStatus = (status: string) => {
    if (status === "OFF_DUTY") {
      setOffDutyDate("");
      setOffDutyTime("");
      setOffDutyError("");
      setOffDutyDialog(true);
    } else {
      setStatus(status);
    }
  };
  const submitOffDuty = (event: FormEvent) => {
    event.preventDefault();
    const hasDate = Boolean(offDutyDate);
    const hasTime = Boolean(offDutyTime);
    if (hasDate !== hasTime) {
      setOffDutyError("Choose both an end date and a return time.");
      return;
    }
    if (hasDate && `${offDutyDate}T${offDutyTime}` < `${minimumCentral.date}T${minimumCentral.time}`) {
      setOffDutyError("Choose a future America/Chicago time.");
      return;
    }
    setOffDutyError("");
    setStatus("OFF_DUTY", hasDate ? `${offDutyDate}T${offDutyTime}:00` : null);
  };
  return (
    <>
      <Menu>
        <MenuButton disabled={assign.isPending} aria-label={`${tech.name}: ${current.label}. Change status`}
          className="inline-flex shrink-0 cursor-pointer items-center gap-0.5 rounded-sm outline-offset-2 disabled:cursor-wait disabled:opacity-60">
          <Badge tone={current.tone}>{current.label}</Badge>
          <ChevronDown className="size-3 text-fg-muted" aria-hidden />
        </MenuButton>
        <MenuItems anchor={{ to: "bottom end", gap: 4 }} transition
          className="z-[1200] grid min-w-40 border border-line bg-card p-1 shadow-lg transition duration-100 ease-out focus:outline-none data-closed:opacity-0">
          {TECH_ORDER.map(status => (
            <MenuItem key={status}>
              <button type="button" onClick={() => status !== tech.status && chooseStatus(status)}
                className="flex items-center justify-between gap-3 rounded-sm px-2.5 py-1.5 text-left text-xs text-fg data-focus:bg-surface-raised">
                <Badge tone={personnelStatus(status).tone}>{personnelStatus(status).label}</Badge>
                {status === tech.status && <Check className="size-3.5 text-accent-cyan" aria-hidden />}
              </button>
            </MenuItem>
          ))}
        </MenuItems>
      </Menu>
      {offDutyDialog && (
        <Dialog open onClose={() => setOffDutyDialog(false)} title={`Set ${tech.name} off duty`} size="sm">
          <form onSubmit={submitOffDuty} className="grid gap-4">
            <p className="text-xs text-fg-secondary">
              Choose a scheduled return time in America/Chicago. Leave both fields blank for an indefinite OFF_DUTY status.
              Scheduled returns are processed within one minute.
            </p>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Off-duty end date">
                <Input type="date" min={minimumCentral.date} value={offDutyDate} onChange={event => setOffDutyDate(event.target.value)} />
              </Field>
              <Field label="Return time (America/Chicago)">
                <Input type="time" step={60}
                  min={offDutyDate === minimumCentral.date ? minimumCentral.time : undefined}
                  value={offDutyTime} onChange={event => setOffDutyTime(event.target.value)} />
              </Field>
            </div>
            {offDutyError && <Notice tone="danger">{offDutyError}</Notice>}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" onClick={() => setOffDutyDialog(false)}>Cancel</Button>
              <Button type="submit" disabled={assign.isPending}>Set off duty</Button>
            </div>
          </form>
        </Dialog>
      )}
    </>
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

/** "⋯" button with an action menu (Headless UI Menu: arrow keys, Escape, and outside clicks are handled). */
function RowMenu({ label, actions, disabled }: { label: string; actions: Action[]; disabled: boolean }) {
  return (
    <Menu>
      <MenuButton as={Button} size="icon-sm" variant="ghost" icon={MoreHorizontal} aria-label={label} disabled={disabled} />
      <MenuItems anchor={{ to: "bottom end", gap: 4 }} transition
        className="z-[1200] grid min-w-56 border border-line bg-card p-1 shadow-lg transition duration-100 ease-out focus:outline-none data-closed:opacity-0">
        {actions.map(([text, action]) => (
          <MenuItem key={text}>
            <button type="button" onClick={action} className="rounded-sm px-2.5 py-1.5 text-left text-xs text-fg data-focus:bg-surface-raised">{text}</button>
          </MenuItem>
        ))}
      </MenuItems>
    </Menu>
  );
}

type Breakdown = "deployable" | "site" | "equipment" | "personnel";
type CategoryKey = "equipment" | "personnel" | "sites" | "installed";
const CATEGORY_LABELS: Record<CategoryKey, string> = { equipment: "Ready equipment", personnel: "Personnel", sites: "Site status", installed: "Equipment status" };
/** The two pooled groups and the categories each pools; the scores themselves come from the server. */
const GROUPS: Record<"deployable" | "site", { label: string; categories: CategoryKey[] }> = {
  deployable: { label: "Deployable readiness", categories: ["equipment", "personnel"] },
  site: { label: "Overall site readiness", categories: ["sites", "installed"] },
};
const percentText = (score: ReadinessScore | undefined) => score?.percent == null ? "—" : `${score.percent}%`;
/** Status labels as prose: "Deployed, Maintenance, or Failed". */
const list = (values: string[]) => {
  const labels = values.map(value => equipmentStatus(value).label);
  return labels.length < 2 ? labels.join("") : `${labels.slice(0, -1).join(", ")}${labels.length > 2 ? "," : ""} or ${labels[labels.length - 1]}`;
};

/** Preparedness at a glance, scored on the server. Every card opens a breakdown. */
function Preparedness({ data }: { data: ResourceData }) {
  const { equipment, personnel } = data;
  const [breakdown, setBreakdown] = useState<Breakdown | null>(null);
  const scores = useReadiness(data);
  const movable = equipment.filter(item => !item.is_permanent);
  const count = <T,>(items: T[], test: (item: T) => boolean) => items.filter(test).length;
  const failed = count(movable, item => item.status === "FAILED");
  const unavailable = count(movable, item => item.status === "UNAVAILABLE");
  const dash = data.loading || !scores;
  const groupHint = (key: "deployable" | "site") => GROUPS[key].categories.map(category => `${CATEGORY_LABELS[category].split(" ")[0]} ${percentText(scores?.[category])}`).join(" · ");

  const figures: { key: Breakdown; label: string; value: string; hint: string; tone: Tone; icon: LucideIcon }[] = [
    { key: "deployable", label: "Deployable readiness", value: percentText(scores?.deployable), icon: Gauge,
      tone: readinessTone(scores?.deployable.percent ?? null), hint: groupHint("deployable") },
    { key: "site", label: "Overall site readiness", value: percentText(scores?.site), icon: MapPin,
      tone: readinessTone(scores?.site.percent ?? null), hint: groupHint("site") },
    { key: "equipment", label: "Equipment ready", value: `${scores?.equipment.points ?? 0} / ${scores?.equipment.total ?? 0}`, icon: Activity, tone: "neutral",
      hint: `${count(movable, item => item.status === "DEPLOYED")} deployed · ${count(movable, item => item.status === "MAINTENANCE")} maint.`
        + (failed + unavailable ? ` · ${failed} failed · ${unavailable} unavail. not counted` : "") },
    { key: "personnel", label: "Tech readiness", value: percentText(scores?.personnel), icon: HardHat, tone: readinessTone(scores?.personnel.percent ?? null),
      hint: `${scores?.personnel.points ?? 0} of ${scores?.personnel.total ?? 0} weighted points · ${count(personnel, t => t.status === "AVAILABLE")} available · ${count(personnel, t => t.status === "EN_ROUTE")} en route · ${count(personnel, t => t.status === "COMMITTED")} committed · ${count(personnel, t => t.status === "OFF_DUTY")} off duty` },
  ];

  return (
    <>
      <section aria-label="Preparedness" className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-3 xl:grid-cols-4">
        {figures.map(figure => (
          <button key={figure.key} type="button" title="Select for the breakdown" onClick={() => setBreakdown(figure.key)} disabled={dash}
            className="flex items-start justify-between gap-3 bg-card px-5 py-4 text-left transition-colors hover:bg-surface-raised focus-visible:-outline-offset-2">
            <Stat label={figure.label} value={dash ? "—" : figure.value} hint={dash ? undefined : figure.hint} tone={figure.tone} />
            <figure.icon className="size-5 shrink-0 text-fg-muted" strokeWidth={1.6} aria-hidden />
          </button>
        ))}
      </section>
      {breakdown && scores && <ReadinessDialog data={data} scores={scores} focus={breakdown} onClose={() => setBreakdown(null)} />}
    </>
  );
}

/** Fiber sites with a tech or movable equipment at them. */
const coveredSites = ({ personnel, equipment }: ResourceData) => new Set(
  [...personnel.map(personnelSiteId), ...equipment.map(equipmentSiteId)].filter((id): id is number => id != null));

const BREAKDOWN_TITLES: Record<Breakdown, string> = {
  deployable: "Deployable readiness", site: "Overall site readiness", equipment: "Equipment readiness", personnel: "Tech readiness",
};

/**
 * A readiness breakdown: Deployable and Site show their combined score and categories; the other cards show their own
 * category. Scores come from the server and every "Scores" cell and explanation from its rules.
 */
function ReadinessDialog({ data, scores, focus, onClose }: { data: ResourceData; scores: NonNullable<ReturnType<typeof useReadiness>>; focus: Breakdown; onClose: () => void }) {
  const rules = useResourceRules();
  if (!rules) return null;
  const group = focus === "deployable" || focus === "site" ? { key: focus, ...GROUPS[focus], score: scores[focus] } : null;
  const movable = data.equipment.filter(item => !item.is_permanent);
  const pool = movable.filter(item => item.status in rules.movable_scores);
  const installs = data.equipment.filter(item => item.is_permanent);
  const installNotReady = (status: string) => (rules.install_scores[status] ?? 0) < 1;
  const tally = <T,>(items: T[], test: (item: T) => boolean) => items.filter(test).length;
  const pts = (value: number) => Number.isInteger(value) ? String(value) : value.toFixed(1);
  const show = (key: CategoryKey) => focus === key || !!group?.categories.includes(key);
  const covered = coveredSites(data);
  const notGood = data.sites.filter(site => site.status !== "GOOD").sort(byUrgency);
  const deployed = movable.filter(item => item.status === "DEPLOYED");
  const techOrder = [...data.personnel].sort((a, b) => TECH_ORDER.indexOf(a.status) - TECH_ORDER.indexOf(b.status) || a.name.localeCompare(b.name));
  const uncounted = Object.keys(EQUIPMENT_STATUSES).filter(status => !(status in rules.movable_scores));
  const siteRule = `A site shows the more severe of its operator status and its equipment. ${list(rules.degrading_movable_statuses)} equipment or a permanent install in ${list(rules.degrading_install_statuses)} status degrades it.`;
  const description = focus === "deployable"
    ? `Every movable equipment item${uncounted.length ? ` except ${list(uncounted)} items` : ""} and every tech (off duty included) counts once, scored as shown below.`
    : focus === "site" ? `Overall site readiness pools each fiber site's status and every permanent install, scored as shown below. ${siteRule}`
    : focus === "equipment" ? `Movable equipment, scored as shown below.${uncounted.length ? ` ${list(uncounted)} items (with an outside custodian) are not counted.` : ""}`
    : "Every tech counts, off duty included, scored as shown below.";

  return (
    <Dialog open onClose={onClose} size="lg" title={BREAKDOWN_TITLES[focus]} description={description}>
      <div className="grid gap-5">
        {group && (
          <div className="flex flex-wrap items-end gap-x-6 gap-y-2">
            <Stat label={group.label} value={percentText(group.score)} tone={readinessTone(group.score.percent)}
              hint={`${pts(group.score.points)} of ${group.score.total} points`} />
            {group.categories.map(key => (
              <Stat key={key} label={CATEGORY_LABELS[key]} value={percentText(scores[key])} tone={readinessTone(scores[key].percent)}
                hint={`${pts(scores[key].points)} / ${scores[key].total} · ${group.score.total ? Math.round((100 * scores[key].total) / group.score.total) : 0}% of items`} />
            ))}
          </div>
        )}

        {show("equipment") && (
          <BreakdownSection label={CATEGORY_LABELS.equipment} score={scores.equipment} note={`Movable items only; ${installs.length} permanent install(s) count toward site readiness.`}
            rows={Object.entries(EQUIPMENT_STATUSES).map(([status, { label, tone }]) => ({ label, tone, value: tally(movable, item => item.status === status),
              score: scoreLabel(rules.movable_scores, status) }))}
            extra={<>
              <ul className="grid gap-1 text-[11px] text-fg-secondary sm:grid-cols-3">
                {data.categories.map(({ key, label }) => {
                  const items = pool.filter(item => item.category === key);
                  return <li key={key}>{label}: <span className="font-semibold text-fg tabular-nums">{tally(items, item => item.status === "READY")} / {items.length}</span> ready</li>;
                })}
              </ul>
              {focus === "equipment" && <BreakdownList title="Not ready" empty="Every movable item is ready."
                items={movable.filter(item => item.status !== "READY").map(item => ({ key: item.id, name: item.name, detail: `${equipmentStatus(item.status).label} · ${item.location.label}` }))} />}
              {deployed.length > 0 && <p className="text-[11px] text-fg-muted">Deployed across {new Set(deployed.map(equipmentSiteId).filter(id => id != null)).size} site(s).</p>}
            </>} />
        )}

        {show("personnel") && (
          <BreakdownSection label={CATEGORY_LABELS.personnel} score={scores.personnel}
            rows={Object.entries(PERSONNEL_STATUSES).map(([status, { label, tone }]) => ({ label, tone, value: tally(data.personnel, tech => tech.status === status), score: scoreLabel(rules.personnel_scores, status) }))}
            extra={focus === "personnel" && <BreakdownList title="Techs" empty="No techs recorded."
              items={techOrder.map(tech => ({ key: tech.id, name: tech.name, detail: `${personnelStatus(tech.status).label} · ${tech.site_name}` }))} />} />
        )}

        {show("sites") && (
          <BreakdownSection label={CATEGORY_LABELS.sites} score={scores.sites}
            rows={(Object.entries(SITE_STATUS) as [SiteStatus, (typeof SITE_STATUS)[SiteStatus]][]).map(([status, { label, tone }]) => ({ label, tone, value: tally(data.sites, site => site.status === status), score: scoreLabel(rules.site_scores, status) }))}
            extra={<BreakdownList title="Down and degraded" empty="Every fiber site is good."
              items={notGood.map(site => ({ key: site.id, name: site.name, swatch: SITE_STATUS[site.status].swatch,
                detail: [SITE_STATUS[site.status].label, site.manual_status !== "GOOD" && site.status_note, covered.has(site.id) ? "" : "no resources assigned"].filter(Boolean).join(" · ") }))} />} />
        )}

        {show("installed") && (
          <BreakdownSection label={CATEGORY_LABELS.installed} score={scores.installed}
            note={`Permanent installs only; movable equipment is under Deployable readiness. An install in ${list(rules.degrading_install_statuses)} status also degrades its site.`}
            rows={rules.install_statuses.map(status => ({ ...equipmentStatus(status), value: tally(installs, item => item.status === status), score: scoreLabel(rules.install_scores, status) }))}
            extra={<BreakdownList title="Not ready" empty="Every permanent install is ready."
              items={installs.filter(item => installNotReady(item.status)).map(item => ({ key: item.id, name: item.name, detail: `${equipmentStatus(item.status).label} · ${item.location.site_name ?? item.location.label}` }))} />} />
        )}
      </div>
    </Dialog>
  );
}

/** Named items behind a breakdown, such as the sites that are not good. */
function BreakdownList({ title, empty, items }: { title: string; empty: string; items: { key: number; name: string; detail: string; swatch?: string }[] }) {
  return (
    <div>
      <h4 className="mb-1 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">{title}</h4>
      {items.length === 0 ? <p className="text-[11px] text-fg-muted">{empty}</p> : (
        <ul className="grid gap-x-4 gap-y-1 text-[11px] sm:grid-cols-2">
          {items.map(item => (
            <li key={item.key} className="flex min-w-0 items-center gap-1.5">
              {item.swatch && <span className="size-2 shrink-0 rounded-full" style={{ background: item.swatch }} aria-hidden />}
              <span className="truncate font-semibold text-fg">{item.name}</span>
              <span className="truncate text-fg-muted">{item.detail}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function BreakdownSection({ label, score, rows, note, extra }: {
  label: string; score: ReadinessScore; rows: { label: string; tone: Tone; value: number; score: string }[]; note?: string; extra?: ReactNode;
}) {
  const percent = score.percent;
  return (
    <section aria-label={label} className="grid gap-2 border-t border-line pt-4">
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="text-xs font-semibold text-fg">{label}</h3>
        <span className="text-[11px] text-fg-muted tabular-nums">{percent ?? "—"}% · {Number.isInteger(score.points) ? score.points : score.points.toFixed(1)} of {score.total}</span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-surface-raised" aria-hidden>
        <div className="h-full bg-accent-cyan" style={{ width: `${percent ?? 0}%` }} />
      </div>
      <table className="w-full text-left text-[11px]">
        <thead className="text-fg-muted"><tr><th className="py-1 font-medium">Status</th><th className="py-1 text-right font-medium">Count</th><th className="py-1 text-right font-medium">Scores</th></tr></thead>
        <tbody>
          {rows.map(row => (
            <tr key={row.label} className="border-t border-line">
              <td className="py-1.5"><Badge tone={row.tone}>{row.label}</Badge></td>
              <td className="py-1.5 text-right font-semibold text-fg tabular-nums">{row.value}</td>
              <td className="py-1.5 text-right text-fg-muted tabular-nums">{row.score}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {extra}
      {note && <p className="text-[11px] text-fg-muted">{note}</p>}
    </section>
  );
}
