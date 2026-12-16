import type { ReactNode } from "react";
import { Badge } from "../../components/ui/Badge";
import { Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Dialog } from "../../components/ui/Dialog";
import {
  EQUIPMENT_STATUSES, SITE_STATUS, equipmentStatus, locationKinds, personnelStatus, scoreLabel, useResourceRules, type ResourceRules,
} from "./resources";

/** Status labels as prose: "Deployed, Maintenance, or Failed". */
const list = (values: string[]) => {
  const labels = values.map(value => equipmentStatus(value).label);
  return labels.length < 2 ? labels.join("") : `${labels.slice(0, -1).join(", ")}${labels.length > 2 ? "," : ""} or ${labels[labels.length - 1]}`;
};

/** Every Resource Allocation rule, read from the server's rules (GET /resources/rules) so it never drifts from what is enforced. */
export function RulesDialog({ home, onClose }: { home: string; onClose: () => void }) {
  const rules = useResourceRules();
  return (
    <Dialog open onClose={onClose} size="lg" title="Resource Allocation rules"
      description="How site status, equipment locations, and readiness scores are decided. The server enforces these rules.">
      {rules ? <Rules rules={rules} home={home} /> : <Skeleton className="h-64" />}
    </Dialog>
  );
}

function Rules({ rules, home }: { rules: ResourceRules; home: string }) {
  const kinds = locationKinds(home);
  return (
    <div className="grid gap-6 text-xs text-fg-secondary">
      <Section title="Site status">
        <ul className="grid list-disc gap-1.5 pl-4">
          <li>A site shows the more severe of the allocator's status and its equipment's status ({rules.site_statuses.map(status => SITE_STATUS[status].label).join(" → ")}).</li>
          <li>Equipment makes a site degraded when movable equipment there (onsite or carried by a tech at the site) is {list(rules.degrading_movable_statuses)}, or a permanent install is {list(rules.degrading_install_statuses)}. Equipment never sets a site down.</li>
          <li>Equipment can only make a site worse. Setting {SITE_STATUS.GOOD.label} clears the allocator's status, but the site still shows its equipment's status.</li>
          <li>An allocator's status stays until an allocator changes it; equipment changes never clear it. It can carry a comment of up to {rules.max_site_note_length} characters.</li>
        </ul>
      </Section>

      <Section title="Equipment status, location, and readiness">
        <Table minWidth={560} compact>
          <thead><tr><Th>Status</Th><Th>Movable equipment may be</Th><Th>Permanent install</Th><Th className="text-right">Movable score</Th><Th className="text-right">Install score</Th></tr></thead>
          <tbody>
            {Object.keys(EQUIPMENT_STATUSES).map(status => (
              <tr key={status}>
                <Td><Badge tone={equipmentStatus(status).tone}>{equipmentStatus(status).label}</Badge></Td>
                <Td>{(rules.status_locations[status] ?? []).map(kind => kinds[kind] ?? kind).join(", ") || "Nowhere"}</Td>
                <Td>{rules.install_statuses.includes(status)
                  ? rules.degrading_install_statuses.includes(status) ? "Allowed; degrades its site" : "Allowed"
                  : "Not allowed"}</Td>
                <Td className="text-right tabular-nums">{scoreLabel(rules.movable_scores, status)}</Td>
                <Td className="text-right tabular-nums">{rules.install_statuses.includes(status) ? scoreLabel(rules.install_scores, status) : "—"}</Td>
              </tr>
            ))}
          </tbody>
        </Table>
        <p className="mt-2">A permanent install is always at its own site. Any status other than Ready needs a reason, saved as the status description.</p>
      </Section>

      <div className="grid gap-6 sm:grid-cols-2">
        <Section title="Site scores"><Scores scores={rules.site_scores} label={status => <Badge tone={SITE_STATUS[status as keyof typeof SITE_STATUS].tone}>{SITE_STATUS[status as keyof typeof SITE_STATUS].label}</Badge>} /></Section>
        <Section title="Tech scores"><Scores scores={rules.personnel_scores} label={status => <Badge tone={personnelStatus(status).tone}>{personnelStatus(status).label}</Badge>} /></Section>
      </div>
      <p>Deployable readiness pools movable equipment and techs. Overall site readiness pools site statuses and permanent installs. Select a readiness figure on the board for its breakdown.</p>
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="mb-2 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">{title}</h3>
      {children}
    </section>
  );
}

function Scores({ scores, label }: { scores: Record<string, number>; label: (status: string) => ReactNode }) {
  return (
    <Table minWidth={0} compact>
      <thead><tr><Th>Status</Th><Th className="text-right">Score</Th></tr></thead>
      <tbody>{Object.keys(scores).map(status => <tr key={status}><Td>{label(status)}</Td><Td className="text-right tabular-nums">{scoreLabel(scores, status)}</Td></tr>)}</tbody>
    </Table>
  );
}
