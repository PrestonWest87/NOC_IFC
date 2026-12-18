import { useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { Checkbox, Field, Textarea } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { FiberIncidentBoardIncident, FiberIncidentClosureResponse } from "./fiberIncidents";

export function CloseIncidentDialog({ incident, unrestoredSpanCount, onClose, onClosed }: {
  incident: FiberIncidentBoardIncident;
  unrestoredSpanCount: number;
  onClose: () => void;
  onClosed: (result: FiberIncidentClosureResponse) => void;
}) {
  const [confirmUnrestored, setConfirmUnrestored] = useState(false);
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const close = useMutation({
    mutationFn: () => api.post<FiberIncidentClosureResponse>(`/fiber-incidents/${incident.incident.id}/close`, {
      confirmUnrestored,
      closureReason: reason || null,
    }).then(response => response.data),
    onSuccess: result => { onClosed(result); onClose(); },
    onError: reason => setError(getApiErrorMessage(reason, "The incident could not be closed.")),
  });
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (unrestoredSpanCount > 0 && !confirmUnrestored) {
      setError("Confirm that unresolved fiber sections will remain in the archive.");
      return;
    }
    if (unrestoredSpanCount > 0 && !reason.trim()) {
      setError("A closure reason is required while sections remain unrestored.");
      return;
    }
    setError(null);
    close.mutate();
  };

  return (
    <Dialog open onClose={onClose} title="Close fiber incident"
      description={`${incident.incident.aLocation} → ${incident.incident.zLocation}`}
      footer={<>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="danger" type="submit" form="close-fiber-incident-form" loading={close.isPending}>Close incident</Button>
      </>}>
      <form id="close-fiber-incident-form" onSubmit={submit} className="grid gap-4">
        {unrestoredSpanCount > 0 && <div className="grid gap-3 border border-accent-amber/40 bg-accent-amber/10 p-3">
          <p className="text-xs text-fg">{unrestoredSpanCount} affected span(s) are still unrestored. They remain visible in Incident History.</p>
          <Checkbox checked={confirmUnrestored} onChange={setConfirmUnrestored}
            label="I understand that this incident will close with unresolved fiber work." />
          <Field label="Closure reason" required>
            <Textarea required maxLength={2_000} rows={3} value={reason} onChange={event => setReason(event.target.value)} />
          </Field>
        </div>}
        {unrestoredSpanCount === 0 && <p className="text-xs text-fg-secondary">All known affected spans are restored. Closure will save the factual brief and KMZ state.</p>}
        {error && <p role="alert" className="text-xs text-accent-red">{error}</p>}
      </form>
    </Dialog>
  );
}
