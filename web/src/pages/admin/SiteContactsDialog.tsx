import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, RefreshCw, Save, Trash2 } from "lucide-react";
import { Dialog } from "../../components/ui/Dialog";
import { Button } from "../../components/ui/Button";
import { Field, Input } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import { Skeleton } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { CONTACT_FIELD_LIMITS as FIELD_LIMITS, validateContactField, type ContactField } from "../../utils/contactValidation";
import { toast } from "../../utils/toast";

type SiteContact = { id?: number; name: string; phone: string; email: string };
type ApiContact = { id?: number; name?: string | null; phone?: string | null; email?: string | null };
type ContactErrors = Partial<Record<ContactField, string>>;

const MAX_CONTACTS = 50;

const fromApi = (contacts: ApiContact[] = []): SiteContact[] =>
  contacts.map(contact => ({ id: contact.id, name: contact.name || "", phone: contact.phone || "", email: contact.email || "" }));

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
