import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Dialog } from "../../components/ui/Dialog";
import { MarkdownContent, MarkdownPreview } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import { useAuth } from "../../utils/AuthContext";
import { hasActionPermission, isAdministrator } from "../../utils/permissions";
import { formatInChicago, formatTimeInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { shiftTone, type ShiftLogEntry } from "./logbook";

/** Entries as a timeline of clickable rows: time, analyst, shift, role, and a two-line preview. */
export function EntryList({ entries, onSelect }: { entries: ShiftLogEntry[]; onSelect: (entry: ShiftLogEntry) => void }) {
  return (
    <ol className="divide-y divide-line">
      {entries.map(entry => (
        <li key={entry.id}>
          <button type="button" onClick={() => onSelect(entry)}
            className="grid w-full grid-cols-[72px_minmax(0,1fr)] gap-3 px-5 py-3 text-left transition-colors hover:bg-surface-raised/50 focus-visible:bg-surface-raised/50 focus-visible:outline-none">
            <time className="pt-px text-[11px] text-fg-muted tabular-nums">{formatTimeInChicago(entry.created_at)}</time>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-xs font-semibold text-fg">{entry.analyst || "Unknown"}</span>
                {entry.shift_period && <Badge tone={shiftTone(entry.shift_period)}>{entry.shift_period}</Badge>}
                {entry.author_role && <span className="text-[10px] tracking-[.08em] text-fg-muted uppercase">{entry.author_role}</span>}
              </div>
              <p className="mt-1 line-clamp-2 text-xs leading-5 text-fg-secondary [&_strong]:text-fg"><MarkdownPreview content={entry.content ?? ""} /></p>
            </div>
          </button>
        </li>
      ))}
    </ol>
  );
}

/** Full entry with its metadata. The author, `Action: Manage Shift Logs`, or an administrator can delete it. */
export function EntryDialog({ entry, onClose }: { entry: ShiftLogEntry | null; onClose: () => void }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const own = Boolean(entry?.analyst && [user?.username, user?.full_name].includes(entry.analyst));
  const canDelete = hasActionPermission(user, "Action: Submit Shift Log")
    && (isAdministrator(user) || own || hasActionPermission(user, "Action: Manage Shift Logs"));

  const remove = useMutation({
    mutationFn: (id: number) => api.patch<{ status: string; message?: string }>(`/logbook/entries/${id}`, { is_deleted: true }).then(r => r.data),
    onSuccess: data => {
      if (data.status !== "ok") {
        toast({ tone: "danger", title: "Entry not deleted", message: data.message });
        return;
      }
      toast({ tone: "success", title: "Entry deleted", message: "It no longer appears in the log or in handoff reports." });
      queryClient.invalidateQueries({ queryKey: ["logbook"] });
      onClose();
    },
    onError: error => toast({ tone: "danger", title: "Entry not deleted", message: getApiErrorMessage(error, "The entry could not be deleted.") }),
  });

  return (
    <Dialog open={entry !== null} onClose={onClose} size="lg"
      title={entry?.analyst || "Shift log entry"}
      description={entry && [formatInChicago(entry.created_at), entry.shift_period, entry.author_role?.toUpperCase()].filter(Boolean).join(" · ")}
      footer={entry && canDelete && (
        <ConfirmButton size="sm" icon={Trash2} loading={remove.isPending}
          confirmTitle="Delete this entry?" confirmLabel="Delete entry"
          confirmDescription="It is removed from the log and from future handoff reports. The record is kept, but it cannot be restored from this page."
          onConfirm={() => remove.mutate(entry.id)}>
          Delete
        </ConfirmButton>
      )}>
      {entry && (
        <div className="text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_h4]:text-fg [&_strong]:text-fg">
          {/* Typed notes rely on single line breaks, which Markdown would fold into spaces. */}
          <MarkdownContent content={(entry.content ?? "").replace(/(?<!\n)\n(?!\n)/g, "  \n")} />
        </div>
      )}
    </Dialog>
  );
}
