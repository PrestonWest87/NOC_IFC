import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { PenLine, Plus, Save } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import { Checkbox, Field, Input, Textarea } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { SIGNATURES_KEY, useSignatures, type EmailSignature } from "./email";

type Draft = { id: number | null; name: string; content: string; is_active: boolean; is_default: boolean };
const EMPTY: Draft = { id: null, name: "", content: "", is_active: true, is_default: false };
const body = ({ name, content, is_active, is_default }: Draft | EmailSignature) => ({ name, content, is_active, is_default });

/** Administrator management of shared plain-text signatures; sent messages and schedules keep a snapshot of theirs. */
export function SignaturesTab() {
  const queryClient = useQueryClient();
  const signatures = useSignatures(true);
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const refresh = () => queryClient.invalidateQueries({ queryKey: SIGNATURES_KEY });
  const failed = (title: string) => (error: unknown) => toast({ tone: "danger", title, message: getApiErrorMessage(error) });

  const save = useMutation({
    mutationFn: () => draft.id
      ? api.put(`/operational-email/signatures/${draft.id}`, body(draft))
      : api.post("/operational-email/signatures", body(draft)),
    onSuccess: () => {
      toast({ tone: "success", title: draft.id ? "Signature saved" : "Signature created" });
      setDraft(EMPTY);
      refresh();
    },
    onError: failed("Signature not saved"),
  });
  const update = useMutation({
    mutationFn: (signature: EmailSignature) => api.put(`/operational-email/signatures/${signature.id}`, body(signature)),
    onSuccess: refresh,
    onError: failed("Signature not updated"),
  });
  const deactivate = useMutation({
    mutationFn: (id: number) => api.delete(`/operational-email/signatures/${id}`),
    onSuccess: () => {
      toast({ tone: "success", title: "Signature deactivated", message: "Past deliveries keep their snapshot." });
      refresh();
    },
    onError: failed("Signature not deactivated"),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (draft.name.trim() && draft.content.trim()) save.mutate();
  };
  const list = signatures.data ?? [];

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(320px,.8fr)_minmax(0,1.2fr)]">
      <Panel title={draft.id ? "Edit signature" : "New signature"} description="Captured with each message and scheduled send when it is created."
        action={draft.id !== null && <Button size="sm" variant="ghost" icon={Plus} onClick={() => setDraft(EMPTY)}>New instead</Button>}>
        <form onSubmit={submit} className="grid gap-3">
          <Field label="Name" required><Input value={draft.name} maxLength={100} onChange={event => setDraft(current => ({ ...current, name: event.target.value }))} /></Field>
          <Field label="Text" required><Textarea value={draft.content} maxLength={4000} rows={7} onChange={event => setDraft(current => ({ ...current, content: event.target.value }))} /></Field>
          <Checkbox label="Active (offered to senders)" checked={draft.is_active}
            onChange={event => setDraft(current => ({ ...current, is_active: event.target.checked, is_default: event.target.checked && current.is_default }))} />
          <Checkbox label="Default signature" checked={draft.is_default} disabled={!draft.is_active}
            onChange={event => setDraft(current => ({ ...current, is_default: event.target.checked }))} />
          <div className="flex justify-end gap-2">
            {draft.id !== null && <Button onClick={() => setDraft(EMPTY)}>Cancel</Button>}
            <Button type="submit" variant="primary" icon={Save} loading={save.isPending} disabled={!draft.name.trim() || !draft.content.trim()}>{draft.id ? "Save" : "Create"}</Button>
          </div>
        </form>
      </Panel>

      <Panel flush title="Signatures" description={`${list.length} configured`}>
        {signatures.isLoading ? <div className="p-5"><Skeleton className="h-40" /></div>
          : signatures.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(signatures.error, "Signatures could not be loaded.")}</Notice></div>
          : list.length === 0 ? <EmptyState icon={PenLine} title="No signatures" description="Create one to offer it in the composer." />
          : (
            <ul className="divide-y divide-line">
              {list.map(signature => (
                <li key={signature.id} className="grid gap-2 px-5 py-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-fg">{signature.name}</span>
                    {signature.is_default && <Badge tone="accent">Default</Badge>}
                    {!signature.is_active && <Badge>Inactive</Badge>}
                    <div className="ml-auto flex flex-wrap gap-1">
                      <Button size="sm" variant="ghost" onClick={() => setDraft({ id: signature.id, ...body(signature) })}>Edit</Button>
                      {signature.is_active && !signature.is_default && (
                        <Button size="sm" variant="ghost" disabled={update.isPending} onClick={() => update.mutate({ ...signature, is_default: true })}>Make default</Button>
                      )}
                      {signature.is_active
                        ? (
                          <ConfirmButton size="sm" loading={deactivate.isPending && deactivate.variables === signature.id} confirmTitle="Deactivate this signature?" confirmLabel="Deactivate"
                            confirmDescription="Senders can no longer choose it. Past deliveries and saved schedules keep their copy." onConfirm={() => deactivate.mutate(signature.id)}>
                            Deactivate
                          </ConfirmButton>
                        )
                        : <Button size="sm" variant="ghost" disabled={update.isPending} onClick={() => update.mutate({ ...signature, is_active: true })}>Reactivate</Button>}
                    </div>
                  </div>
                  <p className="text-[11px] leading-5 whitespace-pre-wrap text-fg-muted">{signature.content}</p>
                </li>
              ))}
            </ul>
          )}
      </Panel>
    </div>
  );
}
