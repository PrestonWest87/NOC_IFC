import { useQuery } from "@tanstack/react-query";
import { Clock, Sparkles } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import { MarkdownContent } from "../../components/MarkdownContent";
import { AiOffState } from "../../components/AiOffState";
import { AI_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { BriefProgress, fiberIncidentBriefKey, fiberIncidentGeneration, useBriefGeneration } from "../dashboard/BriefPanel";
import type { FiberIncident } from "./fiberIncidents";

type IncidentBrief = { content: string | null; generated_at: string | null };

/**
 * One incident's latest AI brief, opened from its board card. Holders of Generate Reports can generate a new one;
 * a failed run keeps the previous brief.
 */
export function IncidentBriefDialog({ incident, canGenerate, onClose }: { incident: FiberIncident; canGenerate: boolean; onClose: () => void }) {
  const { ai } = useIntegrations();
  const generation = useBriefGeneration(fiberIncidentGeneration(incident.id));
  const brief = useQuery({
    queryKey: fiberIncidentBriefKey(incident.id),
    queryFn: () => api.get<IncidentBrief>(`/fiber-incidents/${incident.id}/brief`).then(response => response.data),
  });
  const content = brief.data?.content;

  return (
    <Dialog open onClose={onClose} size="lg" title={`Incident brief · #${incident.id}`}
      description={`${incident.aLocation} → ${incident.zLocation}. AI summary of affected route ranges, circuits, crews, and timeline.`}
      footer={<>
        <Button variant="ghost" onClick={onClose} className="mr-auto">Close</Button>
        {canGenerate && (
          <Button variant="primary" icon={Sparkles} loading={generation.running} disabled={!ai} title={ai ? undefined : AI_OFF}
            onClick={generation.start}>{generation.running ? "Generating" : content ? "Regenerate" : "Generate brief"}</Button>
        )}
      </>}>
      <div className="grid gap-3">
        {generation.running && <BriefProgress generation={generation} />}
        {generation.failure && !generation.running && <Notice tone="danger">Generation failed: {generation.failure}</Notice>}
        {brief.isPending ? <Skeleton className="h-40" />
          : brief.isError ? <Notice tone="danger">{getApiErrorMessage(brief.error, "The incident brief could not be loaded.")}</Notice>
            : content ? (
              <>
                <p className="inline-flex items-center gap-1.5 text-[11px] text-fg-muted">
                  <Clock className="size-3.5" aria-hidden />Generated {brief.data.generated_at ? formatInChicago(brief.data.generated_at) : "at an unknown time"}
                </p>
                {/* MarkdownContent sizes headings inline for full pages; a dialog needs them smaller. */}
                <div className="text-xs leading-5 text-fg-secondary [&_h2]:text-[13px]! [&_h3]:text-[13px]! [&_h4]:text-xs! [&_h2]:text-fg [&_h3]:text-fg [&_strong]:text-fg">
                  <MarkdownContent content={content} />
                </div>
              </>
            ) : !generation.running && (ai
              ? <EmptyState title="No brief yet" description={canGenerate ? "Generate a brief to summarize this incident." : "No brief has been generated for this incident yet."} />
              : <AiOffState />)}
      </div>
    </Dialog>
  );
}
