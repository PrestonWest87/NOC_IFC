import { BotOff } from "lucide-react";
import { EmptyState } from "./ui/Data";

/** Placeholder for any AI-generated content while AI is turned off. `inline` fits inside a form or detail pane. */
export function AiOffState({ inline = false, className }: { inline?: boolean; className?: string }) {
  if (inline) {
    return (
      <p role="status" className={`flex items-center gap-2 rounded-sm border border-dashed border-line px-3 py-2 text-xs text-fg-muted ${className ?? ""}`}>
        <BotOff className="size-4 shrink-0" strokeWidth={1.5} aria-hidden />AI is disabled. AI-generated content is unavailable.
      </p>
    );
  }
  return <EmptyState icon={BotOff} title="AI is disabled" description="AI-generated content is unavailable while AI is turned off." className={className} />;
}
