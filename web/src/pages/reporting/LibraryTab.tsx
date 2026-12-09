import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookOpen, Search, Trash2 } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Notice } from "../../components/ui/Badge";
import { Dialog } from "../../components/ui/Dialog";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Input } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { ReportBody } from "./shared";

/** One `/reporting/saved-reports` row. */
type SavedReport = { id: number; title: string | null; author: string | null; content: string | null; created_at: string | null };

const LIBRARY_KEY = ["saved-reports"];

/** Reports saved from the builder: searchable list, a reader dialog, and deletion with `Action: Dispatch Exec Report`. */
export function LibraryTab({ canDelete }: { canDelete: boolean }) {
  const queryClient = useQueryClient();
  const reports = useQuery({ queryKey: LIBRARY_KEY, queryFn: () => api.get<SavedReport[]>("/reporting/saved-reports").then(r => r.data), refetchInterval: 30000 });
  const [search, setSearch] = useState("");
  const [openId, setOpenId] = useState<number | null>(null);
  const open = reports.data?.find(report => report.id === openId) ?? null;

  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const all = reports.data ?? [];
    return needle ? all.filter(report => [report.title, report.author, report.content].some(value => value?.toLowerCase().includes(needle))) : all;
  }, [reports.data, search]);

  const remove = useMutation({
    mutationFn: (id: number) => api.delete(`/reporting/saved-reports/${id}`),
    onSuccess: () => {
      setOpenId(null);
      toast({ tone: "success", title: "Report deleted" });
      queryClient.invalidateQueries({ queryKey: LIBRARY_KEY });
    },
    onError: error => toast({ tone: "danger", title: "Report not deleted", message: getApiErrorMessage(error, "The report could not be deleted.") }),
  });

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative w-full sm:w-[320px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search title, author, or text" aria-label="Search reports" className="pl-9" />
        </label>
        {reports.data && (
          <span className="text-[11px] text-fg-muted sm:ml-auto">
            {visible.length === reports.data.length ? `${visible.length} reports` : `${visible.length} of ${reports.data.length} reports`} · deleted after 30 days
          </span>
        )}
      </div>

      <Panel flush>
        {reports.isLoading ? <div className="p-5"><Skeleton className="h-64" /></div>
          : reports.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(reports.error, "Saved reports could not be loaded.")}</Notice></div>
          : visible.length === 0 ? <EmptyState icon={BookOpen} title={reports.data?.length ? "No matching reports" : "No saved reports"} description={reports.data?.length ? "Nothing matches the search." : "Reports saved from the Report builder appear here."} />
          : (
            <Table minWidth={560}>
              <thead><tr><Th>Title</Th><Th>Author</Th><Th className="text-right">Saved</Th></tr></thead>
              <tbody>
                {visible.map(report => (
                  <tr key={report.id}>
                    <Td className="max-w-0 w-full">
                      <button type="button" onClick={() => setOpenId(report.id)} className="block max-w-full truncate text-left font-semibold text-fg hover:text-accent-cyan">
                        {report.title || "Untitled report"}
                      </button>
                    </Td>
                    <Td className="whitespace-nowrap">{report.author || "Unknown"}</Td>
                    <Td className="whitespace-nowrap text-right tabular-nums">{formatInChicago(report.created_at, undefined, "—")}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
      </Panel>

      <Dialog open={open !== null} onClose={() => setOpenId(null)} size="lg"
        title={open?.title || "Untitled report"}
        description={open && `${open.author || "Unknown"} · ${formatInChicago(open.created_at, undefined, "unknown date")}`}
        footer={canDelete && open && (
          <ConfirmButton icon={Trash2} loading={remove.isPending} confirmTitle="Delete this report?" confirmLabel="Delete"
            confirmDescription={`"${open.title || "Untitled report"}" will be removed from the Shared Library for everyone.`}
            onConfirm={() => remove.mutate(open.id)}>
            Delete
          </ConfirmButton>
        )}>
        {open?.content ? <ReportBody content={open.content} /> : <EmptyState title="This report is empty" />}
      </Dialog>
    </div>
  );
}
