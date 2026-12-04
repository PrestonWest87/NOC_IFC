/** Development-only reference for the shared UI components (route `#/ui-kit`, not in production builds). */
import { useState } from "react";
import { Inbox, Plus, RefreshCw, Trash2 } from "lucide-react";
import { PageShell, Panel } from "../components/ui/PageShell";
import { useTabParam } from "../hooks/useTabParam";
import { Button } from "../components/ui/Button";
import { Checkbox, Field, Input, Select, Textarea } from "../components/ui/Form";
import { Badge, RiskBadge, StatusDot } from "../components/ui/Badge";
import { RISK_LEVELS, type Tone } from "../components/ui/tones";
import { EmptyState, SegmentedControl, Skeleton, Stat, Table, Td, Th } from "../components/ui/Data";
import { Dialog } from "../components/ui/Dialog";
import { toast } from "../utils/toast";

const TABS = [{ id: "controls", label: "Controls" }, { id: "data", label: "Data display" }] as const;
const RANGES = [{ id: "24h", label: "24 hours" }, { id: "7d", label: "7 days" }] as const;
const TONES: Tone[] = ["neutral", "accent", "info", "success", "warning", "alert", "danger", "violet"];

export function UiKitPage() {
  const [tab, setTab] = useTabParam(TABS);
  const [range, setRange] = useState<"24h" | "7d">("24h");
  const [dialogOpen, setDialogOpen] = useState(false);

  return (
    <PageShell eyebrow="Development · Reference" title="UI kit" description="Shared components in components/ui/, on the current theme."
      actions={<Button variant="primary" icon={Plus} onClick={() => setDialogOpen(true)}>Open dialog</Button>}
      tabs={TABS} activeTab={tab} onTabChange={setTab}>
      {tab === "controls" ? (
        <div className="grid gap-5 xl:grid-cols-2">
          <Panel title="Buttons" description="primary · secondary · ghost · danger, sizes sm / md / icon">
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="primary">Primary</Button>
              <Button>Secondary</Button>
              <Button variant="ghost">Ghost</Button>
              <Button variant="danger" icon={Trash2}>Delete</Button>
              <Button loading>Saving</Button>
              <Button disabled>Disabled</Button>
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Button size="sm" icon={RefreshCw}>Refresh</Button>
              <Button size="icon" icon={RefreshCw} aria-label="Refresh" />
              <Button size="icon-sm" variant="ghost" icon={Trash2} aria-label="Delete" />
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Button size="sm" onClick={() => toast({ tone: "success", title: "Profile saved" })}>Success toast</Button>
              <Button size="sm" onClick={() => toast({ tone: "warning", title: "Permission required", message: "You do not have permission to dispatch RCA tickets." })}>Warning toast</Button>
              <Button size="sm" onClick={() => toast({ tone: "danger", title: "Critical Alert: CORE-RTR-01", message: "CRITICAL — North District", action: { label: "Open AIOps RCA", href: "#/aiops-rca" } })}>Danger toast</Button>
            </div>
          </Panel>
          <Panel title="Form controls" action={<SegmentedControl label="Range" options={RANGES} value={range} onChange={setRange} />}>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Site name" hint="As shown on the map" required><Input placeholder="North District" /></Field>
              <Field label="Priority"><Select defaultValue="p2"><option value="p1">P1 · Critical</option><option value="p2">P2 · High</option></Select></Field>
              <Field label="Circuit ID" error="Circuit ID is required"><Input /></Field>
              <Field label="Disabled"><Input disabled value="Read only" /></Field>
              <Field label="Notes" className="sm:col-span-2"><Textarea placeholder="Context for the incoming shift" /></Field>
              <Checkbox label="Include acknowledged alerts" defaultChecked />
            </div>
          </Panel>
          <Panel title="Badges and status">
            <div className="flex flex-wrap gap-2">{TONES.map(tone => <Badge key={tone} tone={tone}>{tone}</Badge>)}</div>
            <div className="mt-3 flex flex-wrap gap-2">{RISK_LEVELS.map(level => <RiskBadge key={level} level={level} />)}</div>
            <div className="mt-3 flex flex-wrap gap-4">
              <StatusDot tone="success" pulse>Live</StatusDot>
              <StatusDot tone="warning">Delayed</StatusDot>
              <StatusDot tone="danger">Down</StatusDot>
            </div>
          </Panel>
          <Panel title="Loading and empty">
            <div className="grid gap-2"><Skeleton className="h-4 w-2/3" /><Skeleton className="h-4 w-1/2" /><Skeleton className="h-20" /></div>
            <EmptyState icon={Inbox} title="No open incidents" description="New incidents appear here as alerts arrive." action={<Button size="sm">View history</Button>} />
          </Panel>
        </div>
      ) : (
        <div className="grid gap-5">
          <Panel>
            <div className="flex flex-wrap divide-x divide-line">
              <Stat className="pr-6" label="Current posture" value="ORANGE" tone="alert" hint="Elevated" />
              <Stat className="px-6" label="Open incidents" value="07" />
              <Stat className="px-6" label="Sites affected" value="04" />
              <Stat className="pl-6" label="Weather alerts" value="03" tone="warning" />
            </div>
          </Panel>
          <Panel flush title="Priority incidents" description="Two items need an operator decision" action={<Button size="sm" variant="ghost">View all</Button>}>
            <Table>
              <thead><tr><Th>Priority</Th><Th>Incident</Th><Th>Site</Th><Th>Age</Th><Th /></tr></thead>
              <tbody>
                <tr><Td><Badge tone="danger">P1 · Critical</Badge></Td><Td className="font-medium text-fg">WAN service interruption</Td><Td>North District</Td><Td>18m</Td><Td><Button size="sm" variant="ghost">Review</Button></Td></tr>
                <tr><Td><Badge tone="warning">P2 · High</Badge></Td><Td className="font-medium text-fg">Circuit degradation</Td><Td>Riverside</Td><Td>42m</Td><Td><Button size="sm" variant="ghost">Review</Button></Td></tr>
              </tbody>
            </Table>
          </Panel>
        </div>
      )}

      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} title="Mark site up" description="Resolves all unresolved alerts for North District."
        footer={<><Button variant="ghost" onClick={() => setDialogOpen(false)}>Cancel</Button><Button variant="primary" onClick={() => setDialogOpen(false)}>Resolve alerts</Button></>}>
        <Field label="Reason"><Textarea placeholder="Optional" /></Field>
      </Dialog>
    </PageShell>
  );
}
