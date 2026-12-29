import { useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { Send } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Field, Input } from "../../components/ui/Form";
import { MarkdownContent } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { stripReportEmojis } from "../../utils/reportText";

/** `{ status, message }` replies from the reporting broadcast and generation endpoints. */
export type StatusReply = { status?: string; message?: string };

/** Long-form report Markdown in the reading style the dashboard briefs use. */
export function ReportBody({ content }: { content: string }) {
  return (
    <div className="max-w-[900px] text-[13px] leading-6 text-fg-secondary [&_h1]:text-fg [&_h2]:text-fg [&_h3]:text-fg [&_h4]:text-fg [&_strong]:text-fg">
      <MarkdownContent content={stripReportEmojis(content)} />
    </div>
  );
}

/**
 * Recipients field and Send button. The server validates the list (comma/semicolon-separated, at most 20 addresses,
 * no line breaks) and formats the HTML email.
 */
export function EmailForm({ endpoint, payload, label }: { endpoint: string; payload: Record<string, string>; label: string }) {
  const { email } = useIntegrations();
  const [recipients, setRecipients] = useState("");
  const send = useMutation({
    mutationFn: () => api.post<StatusReply>(endpoint, {
      ...payload,
      ...(typeof payload.content === "string" ? { content: stripReportEmojis(payload.content) } : {}),
      recipients: recipients.trim(),
    }).then(r => r.data),
    onSuccess: data => data.status === "ok"
      ? toast({ tone: "success", title: `${label} sent`, message: `Sent to ${recipients.trim()}` })
      : toast({ tone: "danger", title: "Email not sent", message: data.message || "The report could not be emailed." }),
    onError: error => toast({ tone: "danger", title: "Email not sent", message: getApiErrorMessage(error, "The report could not be emailed.") }),
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (recipients.trim()) send.mutate();
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-3 sm:flex-row sm:items-end">
      <Field label="Email to" hint="Up to 20 addresses, separated by commas or semicolons." className="flex-1">
        <Input value={recipients} onChange={e => setRecipients(e.target.value)} maxLength={2000} placeholder="noc@example.com, director@example.com" autoComplete="email" />
      </Field>
      <Button type="submit" icon={Send} loading={send.isPending} disabled={!recipients.trim() || !email} title={email ? undefined : EMAIL_OFF} className="sm:mb-[22px]">Send</Button>
    </form>
  );
}
