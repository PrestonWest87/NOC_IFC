import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cpu, Download, Server, type LucideIcon } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { CsvImportControl } from "../../components/CsvImportControl";
import api, { getApiErrorMessage } from "../../utils/api";
import { csvSafe, downloadCsv } from "../../utils/csv";
import { toast } from "../../utils/toast";

/** Hardware columns the import reads (AssetInventoryCommands), so an export re-imports unchanged. */
const HARDWARE_CSV = [
  "ip_address", "asset_name", "host_type", "ip_addresses", "operating_system", "os_architecture", "os_family", "os_product",
  "os_vendor", "os_version", "instances", "critical_instances", "severe_instances", "moderate_instances", "vulnerabilities",
  "critical_vulnerabilities", "severe_vulnerabilities", "moderate_vulnerabilities", "exploit_count", "malware_count",
  "raw_risk_score", "risk_score", "last_updated",
];

/** Hardware and software inventory CSV export (with the tab) and import (Manage Internal Assets) used by the Internal Risk brief. */
export function AssetsSection({ canManage }: { canManage: boolean }) {
  return (
    <div className="grid gap-5">
      <SectionHeader title="Internal assets" description="Hardware and software inventories. The Internal Risk brief correlates them against OSINT and CISA KEVs." />
      {!canManage && <Notice>You can export the inventories. Importing them needs <strong>Manage Internal Assets</strong>.</Notice>}
      <div className="grid gap-5 xl:grid-cols-2">
          <AssetCsv icon={Cpu} title="Software assets" kind="Software" endpoint="/admin/assets/software" columns={["name"]} canImport={canManage}
            requirement={<>a <strong className="text-fg-secondary">name</strong> column</>}
            exportRows={async () => ["software_assets.csv", ["name"], (await api.get<{ name: string }[]>("/admin/assets/software")).data.map(item => [item.name])]} />
          <AssetCsv icon={Server} title="Hardware assets" kind="Hardware" endpoint="/admin/assets/hardware" columns={HARDWARE_CSV} canImport={canManage}
            requirement={<>an <strong className="text-fg-secondary">IP Address</strong> (or ip_address) column</>}
            exportRows={async () => ["hardware_assets.csv", HARDWARE_CSV,
              (await api.get<Record<string, unknown>[]>("/admin/assets/hardware")).data.map(asset => HARDWARE_CSV.map(column => asset[column]))]} />
      </div>
    </div>
  );
}

function AssetCsv({ icon: Icon, title, kind, endpoint, columns, requirement, exportRows, canImport }: {
  icon: LucideIcon;
  title: string;
  kind: string;
  endpoint: string;
  columns: string[];
  requirement: ReactNode;
  exportRows: () => Promise<[string, string[], unknown[][]]>;
  canImport: boolean;
}) {
  const queryClient = useQueryClient();
  const inventory = useQuery({ queryKey: ["admin-assets", endpoint], queryFn: () => api.get<unknown[]>(endpoint).then(response => response.data) });
  const upload = useMutation({
    mutationFn: (csvText: string) => api.post<{ message?: string }>(endpoint, { csv_body: csvText }),
    onSuccess: response => {
      toast({ tone: "success", title: `${kind} assets imported`, message: response.data?.message });
      queryClient.invalidateQueries({ queryKey: ["settings-config"] });
      queryClient.invalidateQueries({ queryKey: ["admin-assets", endpoint] });
    },
    onError: error => toast({ tone: "danger", title: `${kind} assets not imported`, message: getApiErrorMessage(error) }),
  });
  const exportCsv = async () => {
    try {
      const [filename, headers, rows] = await exportRows();
      downloadCsv(filename, headers, rows.map(row => row.map(value => csvSafe(String(value ?? "")))));
    } catch (error) {
      toast({ tone: "danger", title: "Export failed", message: getApiErrorMessage(error) });
    }
  };

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Icon className="size-4 text-fg-muted" aria-hidden />{title}</span>}
      description={canImport ? <>CSV with {requirement}. Importing replaces the whole {kind.toLowerCase()} inventory; export first to keep a copy.</> : undefined}
      action={inventory.data && <Badge tone={inventory.data.length ? "info" : "neutral"}>{inventory.data.length} loaded</Badge>}>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" icon={Download} onClick={() => { void exportCsv(); }} className="h-9">Export CSV</Button>
        {canImport && <CsvImportControl label={`${kind} assets`} mergeOnly pending={upload.isPending} onImport={csvText => upload.mutate(csvText)}
          template={{ filename: `${kind.toLowerCase()}_assets_template.csv`, headers: columns }}
          onError={message => toast({ tone: "danger", title: "CSV not imported", message })} />}
      </div>
    </Panel>
  );
}
