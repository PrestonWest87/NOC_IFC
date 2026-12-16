import { useQuery } from "@tanstack/react-query";
import { Notice } from "../../components/ui/Badge";
import { Skeleton } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { BriefPanel, READINESS_BRIEF_KEY } from "../dashboard/BriefPanel";

type ReadinessBrief = { content: string | null; generated_at: string | null };

/** The latest AI readiness brief; holders of Generate Reports can generate a new one. A failed run keeps the previous brief. */
export function BriefTab({ canGenerate }: { canGenerate: boolean }) {
  const brief = useQuery({ queryKey: READINESS_BRIEF_KEY, queryFn: () => api.get<ReadinessBrief>("/resources/readiness-brief").then(r => r.data) });
  if (brief.isPending) return <Skeleton className="h-64" />;
  if (brief.isError) return <Notice tone="danger">{getApiErrorMessage(brief.error, "The readiness brief could not be loaded.")}</Notice>;
  return (
    <BriefPanel kind="readiness" eyebrow="Resource Allocation" title="Readiness brief"
      description="An AI summary of equipment, tech, and fiber site readiness from the current records, with recommended allocation moves."
      content={brief.data.content} generatedAt={brief.data.generated_at} canGenerate={canGenerate} canBroadcast={false}
      emptyMessage={canGenerate ? "Generate a brief to summarize current readiness." : "No readiness brief has been generated yet."} />
  );
}
