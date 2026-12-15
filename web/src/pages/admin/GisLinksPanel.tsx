import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Save } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { Field, Input, Textarea } from "../../components/ui/Form";
import { Panel } from "../../components/ui/PageShell";
import api, { getApiErrorMessage } from "../../utils/api";
import { hasActionPermission, type PermissionUser } from "../../utils/permissions";
import { toast } from "../../utils/toast";

type GisLink = {
  id: string;
  name: string;
  endpointUrl: string;
  schemaJson: Record<string, unknown>;
  isEnabled: boolean;
  status: string;
};

type GisLinksResponse = { links: GisLink[]; sharedCredentialConfigured: boolean };

const SETTINGS_PATH = "/application-settings/gis-links";

/** Fixed v1 layer destinations; the server enforces the same allowlist. */
export function GisLinksPanel({ user }: { user: PermissionUser | null }) {
  const canManage = hasActionPermission(user, "Action: Manage Application Settings");
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ["gis-links"],
    queryFn: () => api.get<GisLinksResponse>(SETTINGS_PATH).then(response => response.data),
  });
  const [linksJsonOverride, setLinksJsonOverride] = useState<string | null>(null);
  const [credentialJson, setCredentialJson] = useState("");
  const [clearCredential, setClearCredential] = useState(false);
  const linksJson = linksJsonOverride ?? JSON.stringify(query.data?.links ?? [], null, 2);

  const save = useMutation({
    mutationFn: async () => {
      const links: unknown = JSON.parse(linksJson);
      if (!Array.isArray(links)) throw new Error("GIS links must be a JSON array.");
      const payload: { links: unknown[]; sharedCredentialJson?: unknown | null } = { links };
      if (clearCredential) payload.sharedCredentialJson = null;
      else if (credentialJson.trim()) payload.sharedCredentialJson = JSON.parse(credentialJson);
      return api.put(SETTINGS_PATH, payload);
    },
    onSuccess: () => {
      setLinksJsonOverride(null);
      setCredentialJson("");
      setClearCredential(false);
      queryClient.invalidateQueries({ queryKey: ["gis-links"] });
      toast({ tone: "success", title: "GIS link settings saved" });
    },
    onError: error => toast({ tone: "danger", title: "GIS link settings not saved", message: getApiErrorMessage(error) }),
  });

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><KeyRound className="size-4 text-fg-muted" aria-hidden />GIS links</span>}
      description="Map each approved GIS layer to IFC fields and configure one shared login credential.">
      {query.isLoading ? <div className="h-24 animate-pulse rounded bg-line/30" /> : query.isError ? (
        <Notice tone="danger">{getApiErrorMessage(query.error, "GIS link settings could not be loaded.")}</Notice>
      ) : (
        <div className="grid gap-4">
          <div className="flex flex-wrap gap-2" aria-label="GIS link status">
            {query.data?.links.map(link => (
              <Badge key={link.id} tone={link.status === "AVAILABLE" ? "success" : "warning"}>
                {link.name}: {link.status}{link.isEnabled ? " · enabled" : " · not configured"}
              </Badge>
            ))}
            <Badge tone={query.data?.sharedCredentialConfigured ? "success" : "neutral"}>
              Shared credential {query.data?.sharedCredentialConfigured ? "configured" : "not configured"}
            </Badge>
          </div>
          {!canManage && <Notice>Read-only. Editing GIS links requires Manage Application Settings.</Notice>}
          <Field label="GIS link list JSON" hint="V1 accepts only the two supplied HTTPS layer URLs. Give each link its own schemaJson field map; pointKindValues must use GIS-owner-confirmed subtype codes.">
            <Textarea
              className="min-h-48 font-mono text-xs"
              value={linksJson}
              onChange={event => setLinksJsonOverride(event.target.value)}
              disabled={!canManage}
              spellCheck={false}
              aria-label="GIS link list JSON"
            />
          </Field>
          <Field label="Shared GIS credential JSON" hint="Write-only. Leave empty to retain the saved value; use Clear saved credential to remove it.">
            <Input
              type="password"
              autoComplete="new-password"
              value={credentialJson}
              onChange={event => {
                setCredentialJson(event.target.value);
                if (event.target.value) setClearCredential(false);
              }}
              disabled={!canManage}
              placeholder={query.data?.sharedCredentialConfigured ? "Credential saved; enter a replacement or leave blank" : "Enter the GIS login credential object"}
              aria-label="Shared GIS credential JSON"
            />
          </Field>
          {canManage && (
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="primary" icon={Save} loading={save.isPending} onClick={() => save.mutate()}>
                Save GIS links
              </Button>
              {query.data?.sharedCredentialConfigured && (
                <Button size="sm" variant={clearCredential ? "danger" : "secondary"} disabled={save.isPending}
                  onClick={() => { setCredentialJson(""); setClearCredential(value => !value); }}>
                  {clearCredential ? "Credential will be cleared" : "Clear saved credential"}
                </Button>
              )}
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}
