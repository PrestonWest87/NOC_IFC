import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, RefreshCw, Save, Trash2 } from "lucide-react";
import { Dialog } from "../../components/ui/Dialog";
import { Button } from "../../components/ui/Button";
import { Field, Input } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import { Skeleton } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";

type ContactField = "name" | "phone" | "email";
type SiteContact = { id?: number; name: string; phone: string; email: string };
type ApiContact = { id?: number; name?: string | null; phone?: string | null; email?: string | null };
type ContactErrors = Partial<Record<ContactField, string>>;

const MAX_CONTACTS = 50;
const EMAIL_PATTERN = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const PHONE_EXTENSION = / *(?:ext\.?|x|#) *[0-9]{1,10}$/i;
const PHONE_CORE = /^\+?(?:[0-9]|\([0-9]{1,5}\))[0-9(). -]*$/;
const FIELD_LIMITS: Record<ContactField, number> = { name: 128, phone: 64, email: 254 };

const fromApi = (contacts: ApiContact[] = []): SiteContact[] =>
  contacts.map(contact => ({ id: contact.id, name: contact.name || "", phone: contact.phone || "", email: contact.email || "" }));

/** Client-side mirror of the server's contact validation, so problems show next to the field before saving. */
function validateContactField(field: ContactField, rawValue: string): string | undefined {
  if (Array.from(rawValue).some(ch => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f)) return "Control characters are not allowed.";
  const value = rawValue.trim();
  if (!value) return undefined;
  if (value.length > FIELD_LIMITS[field]) return `Use at most ${FIELD_LIMITS[field]} characters.`;
  if (field === "email" && !EMAIL_PATTERN.test(value)) return "Enter one valid email address.";
  if (field !== "phone") return undefined;

  const extension = PHONE_EXTENSION.exec(value);
  const number = (extension ? value.slice(0, extension.index) : value).trimEnd();
  if (!PHONE_CORE.test(number)) return "Use digits, an optional leading +, common separators, and an optional extension.";
  const opening = (number.match(/\(/g) || []).length;
  const closing = (number.match(/\)/g) || []).length;
  if (opening !== closing || opening > 1) return "Use balanced parentheses.";
  if (opening) {
    const start = number.indexOf("(");
    const end = number.indexOf(")", start + 1);
    if (end < 0 || number.indexOf(")") !== end) return "Use balanced parentheses.";
    if (!/^\d+$/.test(number.slice(start + 1, end))) return "Parentheses must contain digits.";
  }
  const digits = (number.match(/[0-9]/g) || []).length;
  if (digits < 7 || digits > 15) return "Use 7 to 15 phone digits, excluding an optional extension.";
  return undefined;
}

/** Administrator editor for the reference contacts listed in a site's automatic ONPAGE emails. */
export function SiteContactsDialog({ site, onClose }: { site: { id: number; name: string } | null; onClose: () => void }) {
  return (
    <Dialog
      open={site !== null}
      onClose={onClose}
      size="lg"
      title={`Site contacts — ${site?.name ?? ""}`}
      description="Reference information shown in automatic ONPAGE email bodies. IFC does not send email to these addresses."
    >
      {site && <ContactsEditor key={site.id} siteId={site.id} />}
    </Dialog>
  );
}

function ContactsEditor({ siteId }: { siteId: number }) {
  const queryKey = ["admin-site-contacts", siteId];
  const contactsQuery = useQuery({
    queryKey,
    queryFn: () => api.get<{ contacts?: ApiContact[] }>(`/admin/location/${siteId}/contacts`).then(response => response.data),
  });

  if (contactsQuery.isLoading) return <div className="grid gap-2"><Skeleton className="h-16" /><Skeleton className="h-16" /></div>;
  if (contactsQuery.isError) {
    return (
      <Notice tone="danger">
        {getApiErrorMessage(contactsQuery.error, "Site contacts could not be loaded.")}
        <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => contactsQuery.refetch()} className="ml-2">Retry</Button>
      </Notice>
    );
  }
  return <ContactsForm siteId={siteId} queryKey={queryKey} initial={fromApi(contactsQuery.data?.contacts)} />;
}

function ContactsForm({ siteId, queryKey, initial }: { siteId: number; queryKey: unknown[]; initial: SiteContact[] }) {
  const queryClient = useQueryClient();
  const [contacts, setContacts] = useState(initial);
  const [errors, setErrors] = useState<Record<number, ContactErrors>>({});

  const save = useMutation({
    mutationFn: (payload: { name: string | null; phone: string | null; email: string | null }[]) =>
      api.put<{ contacts?: ApiContact[] }>(`/admin/location/${siteId}/contacts`, { contacts: payload }).then(response => response.data),
    onSuccess: data => {
      setContacts(fromApi(data.contacts));
      setErrors({});
      queryClient.setQueryData(queryKey, { contacts: data.contacts || [] });
      toast({ tone: "success", title: "Site contacts saved" });
    },
    onError: error => toast({ tone: "danger", title: "Site contacts not saved", message: getApiErrorMessage(error) }),
  });

  const update = (index: number, field: ContactField, value: string) => {
    setContacts(current => current.map((contact, i) => i === index ? { ...contact, [field]: value } : contact));
    setErrors(current => ({ ...current, [index]: { ...current[index], [field]: undefined } }));
  };

  const remove = (index: number) => {
    setContacts(current => current.filter((_contact, i) => i !== index));
    // Shift the remaining rows' errors so they stay attached to the right contact.
    setErrors(current => Object.fromEntries(Object.entries(current).flatMap(([row, rowErrors]) => {
      const oldIndex = Number(row);
      return oldIndex === index ? [] : [[oldIndex > index ? oldIndex - 1 : oldIndex, rowErrors]];
    })));
  };

  const submit = () => {
    const nextErrors: Record<number, ContactErrors> = {};
    contacts.forEach((contact, index) => {
      const rowErrors: ContactErrors = {};
      (Object.keys(FIELD_LIMITS) as ContactField[]).forEach(field => {
        const error = validateContactField(field, contact[field]);
        if (error) rowErrors[field] = error;
      });
      if (Object.keys(rowErrors).length) nextErrors[index] = rowErrors;
    });
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length) {
      toast({ tone: "warning", title: "Check the highlighted fields", message: "Correct the contact fields before saving." });
      return;
    }
    save.mutate(contacts
      .map(({ name, phone, email }) => ({ name: name.trim() || null, phone: phone.trim() || null, email: email.trim() || null }))
      .filter(contact => contact.name || contact.phone || contact.email));
  };

  return (
    <div className="grid gap-3">
      {contacts.length === 0 && <p className="text-xs text-fg-muted">No contacts are listed for this site.</p>}
      {contacts.map((contact, index) => (
        <div key={contact.id ?? `new-${index}`} className="grid items-start gap-3 rounded-sm border border-line p-3 sm:grid-cols-[1fr_1fr_1fr_auto]">
          <Field label="Name" error={errors[index]?.name}>
            <Input value={contact.name} maxLength={FIELD_LIMITS.name} placeholder="Site contact" autoComplete="name" onChange={e => update(index, "name", e.target.value)} />
          </Field>
          <Field label="Phone" error={errors[index]?.phone}>
            <Input type="tel" value={contact.phone} maxLength={FIELD_LIMITS.phone} placeholder="+1 (555) 555-0123 ext 4" autoComplete="tel" onChange={e => update(index, "phone", e.target.value)} />
          </Field>
          <Field label="Email" error={errors[index]?.email}>
            <Input type="email" value={contact.email} maxLength={FIELD_LIMITS.email} placeholder="contact@example.com" autoComplete="email" onChange={e => update(index, "email", e.target.value)} />
          </Field>
          <Button variant="ghost" size="icon-sm" icon={Trash2} aria-label={`Remove contact ${index + 1}`} tooltip="Remove contact" onClick={() => remove(index)} className="text-accent-red sm:mt-6" />
        </div>
      ))}
      <p className="text-[11px] text-fg-muted">All fields are optional; empty rows are dropped on save. A site can have at most {MAX_CONTACTS} contacts.</p>
      <div className="flex flex-wrap justify-between gap-2 border-t border-line pt-3">
        <Button size="sm" icon={Plus} disabled={contacts.length >= MAX_CONTACTS || save.isPending}
          onClick={() => setContacts(current => [...current, { name: "", phone: "", email: "" }])}>Add contact</Button>
        <Button size="sm" variant="primary" icon={Save} loading={save.isPending} onClick={submit}>Save contacts</Button>
      </div>
    </div>
  );
}
