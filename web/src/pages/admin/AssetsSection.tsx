import { useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Cpu, Server, Upload, type LucideIcon } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Field, FileInput } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";

/** Hardware and software inventory CSV uploads used by the Internal Risk brief. Administrator-only. */
export function AssetsSection({ canManage }: { canManage: boolean }) {
  return (
    <div className="grid gap-5">
      <SectionHeader title="Internal assets" description="Upload hardware and software inventories. The Internal Risk brief correlates them against OSINT and CISA KEVs." />
      {!canManage ? <Notice>You can open Internal Assets, but asset imports are administrator-managed.</Notice> : (
        <div className="grid gap-5 xl:grid-cols-2">
          <AssetUpload icon={Cpu} title="Software assets" requirement="name" endpoint="/admin/assets/software" kind="Software"
            validate={header => header.includes("name") ? null : "CSV must contain a 'name' column"} />
          <AssetUpload icon={Server} title="Hardware assets" requirement="IP Address" endpoint="/admin/assets/hardware" kind="Hardware"
            validate={header => header.includes("ip") ? null : "CSV must contain an 'IP Address' column"} />
        </div>
      )}
    </div>
  );
}

function AssetUpload({ icon: Icon, title, requirement, endpoint, kind, validate }: {
  icon: LucideIcon;
  title: string;
  requirement: string;
  endpoint: string;
  kind: string;
  /** Checks the lowercased header row; returns an error message or null. */
  validate: (header: string) => string | null;
}) {
  const queryClient = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);

  const upload = useMutation({
    mutationFn: async (selected: File) => {
      const text = await selected.text();
      const header = (text.split("\n").find(Boolean) ?? "").toLowerCase();
      const problem = validate(header);
      if (problem) throw new Error(problem);
      return api.post<{ message?: string }>(endpoint, { csv_body: text });
    },
    onSuccess: response => {
      toast({ tone: "success", title: `${kind} assets uploaded`, message: response.data?.message });
      setFile(null);
      if (fileRef.current) fileRef.current.value = "";
      queryClient.invalidateQueries({ queryKey: ["settings-config"] });
    },
    onError: error => toast({ tone: "danger", title: "Upload failed", message: getApiErrorMessage(error) }),
  });

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Icon className="size-4 text-fg-muted" aria-hidden />{title}</span>}
      description={<>CSV with a <strong className="text-fg-secondary">{requirement}</strong> column.</>}>
      <div className="grid items-end gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
        <Field label="CSV file"><FileInput ref={fileRef} accept=".csv" onChange={e => setFile(e.target.files?.[0] || null)} /></Field>
        <Button variant="primary" icon={Upload} disabled={!file} loading={upload.isPending} onClick={() => file && upload.mutate(file)}>Upload</Button>
      </div>
    </Panel>
  );
}
