import { useMemo, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, Paperclip, Send, X } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { Notice } from "../../components/ui/Badge";
import { SegmentedControl } from "../../components/ui/Data";
import { Field, FileInput, Input, Select, Textarea } from "../../components/ui/Form";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import api, { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import {
  HISTORY_KEY, SCHEDULED_KEY, WEEKDAYS, chicagoInputToIso, chicagoInputValue, dateTimePickerValue, fiberCircuitDetails,
  fiberMaintenanceDetails, fileToAttachment, includeImmediateAssociatedNetworkOrderIds, isDateTimePicker, mergeSelectedAddresses,
  renderTemplate, uniqueAddresses, useSignatures, useTemplates,
  type ContactOption, type EmailAttachment, type EmailSignature, type EmailTemplate, type ReferenceData, type SourceNotice,
  type TemplateCatalog, type TemplateField,
} from "./email";
import { EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";

const FIBER_BCC_TEMPLATE_KEYS = new Set(["fiber_outage", "fiber_outage_resolution"]);
const MAINTENANCE_FOLLOW_UPS = ["maintenance_start", "maintenance_cancelled", "maintenance_complete"];
const FIBER_FOLLOW_UPS = ["fiber_outage_update", "fiber_outage_resolution"];
/** Read-only controls keep their value readable but look inert. */
const READ_ONLY = "read-only:bg-surface-raised/40 read-only:text-fg-secondary";

const MODES = [{ id: "send", label: "Send now" }, { id: "schedule", label: "Schedule" }] as const;
const CADENCES = [{ id: "once", label: "One-time" }, { id: "daily", label: "Daily" }, { id: "weekly", label: "Weekly" }] as const;
type Delivery = {
  mode: "send" | "schedule";
  cadence: "once" | "daily" | "weekly";
  scheduledAt: string;
  time: string;
  weekday: number;
};

/** Template picker and delivery settings; the message itself remounts per template so switching starts a fresh draft. */
/** Sending and scheduling are separate permissions; a page-only user can draft but not deliver. */
export function ComposeTab({ canManageTemplates, canSend, canSchedule }: { canManageTemplates: boolean; canSend: boolean; canSchedule: boolean }) {
  const [selectedKey, setSelectedKey] = useState("maintenance_notice");
  const catalog = useTemplates(selectedKey === "morning_report");
  const signatures = useSignatures(canManageTemplates);
  const modes = MODES.filter(mode => mode.id === "send" ? canSend : canSchedule);
  const [delivery, setDelivery] = useState<Delivery>(() => ({
    mode: canSend || !canSchedule ? "send" : "schedule", cadence: "once", scheduledAt: chicagoInputValue(new Date(Date.now() + 30 * 60 * 1000)), time: "07:00", weekday: 0,
  }));

  const templates = catalog.data?.templates ?? [];
  const template = templates.find(item => item.key === selectedKey) ?? templates[0];
  if (!catalog.data || !template) return null;
  return (
    <Composer key={template.key} template={template} templates={templates} catalog={catalog.data} onSelectTemplate={setSelectedKey}
      signatures={(signatures.data ?? []).filter(signature => signature.is_active)} delivery={delivery} setDelivery={setDelivery} modes={modes} />
  );
}

function Composer({ template: selectedTemplate, templates, catalog, onSelectTemplate, signatures: activeSignatures, delivery, setDelivery, modes }: {
  modes: (typeof MODES)[number][];
  template: EmailTemplate;
  templates: EmailTemplate[];
  catalog: TemplateCatalog;
  onSelectTemplate: (key: string) => void;
  signatures: EmailSignature[];
  delivery: Delivery;
  setDelivery: Dispatch<SetStateAction<Delivery>>;
}) {
  const { email } = useIntegrations();
  const queryClient = useQueryClient();
  const selectedKey = selectedTemplate.key;
  const [fields, setFields] = useState<Record<string, string>>(() => Object.fromEntries(selectedTemplate.fields.map(field => [
    field.key,
    field.key === "timezone" ? (catalog.timezone_abbreviation || "CST") : field.key === "shift_analysis" ? (catalog.latest_shift_analysis || "") : "",
  ])));
  const [to, setTo] = useState(selectedTemplate.default_to || "");
  const [cc, setCc] = useState(selectedTemplate.default_cc || "");
  const [bcc, setBcc] = useState(selectedTemplate.default_bcc || "");
  // Subject and message follow the template and fields until edited; `null` means untouched.
  const [subjectEdit, setSubjectEdit] = useState<string | null>(null);
  const [bodyEdit, setBodyEdit] = useState<string | null>(null);
  const [attachments, setAttachments] = useState<EmailAttachment[]>([]);
  const [maintenanceNoticeId, setMaintenanceNoticeId] = useState("");
  const [fiberOutageId, setFiberOutageId] = useState("");
  const [maintenanceSourceGrouped, setMaintenanceSourceGrouped] = useState(false);
  const [fiberOutageSourceGrouped, setFiberOutageSourceGrouped] = useState(false);
  const [signatureChoice, setSignatureChoice] = useState("default");
  const edited = useRef(false);
  const [pendingTemplate, setPendingTemplate] = useState<string | null>(null);
  const [selectedNetworkOrderRootIds, setSelectedNetworkOrderRootIds] = useState<string[]>([]);
  const [selectedNetworkOrderIds, setSelectedNetworkOrderIds] = useState<string[]>([]);
  const [excludedNetworkOrderIds, setExcludedNetworkOrderIds] = useState<string[]>([]);
  const [selectedContactKeys, setSelectedContactKeys] = useState<string[]>([]);
  const [selectedOnpageContactKeys, setSelectedOnpageContactKeys] = useState<string[]>([]);
  // Addresses this composer added automatically, so a new selection replaces them without touching typed addresses.
  const autoBccEmailsRef = useRef<string[]>([]);
  const autoContactBccEmailsRef = useRef<string[]>([]);
  const autoParentBccEmailsRef = useRef<string[]>([]);
  const autoParentCcEmailsRef = useRef<string[]>([]);
  const autoOnpageToEmailsRef = useRef<string[]>([]);
  const resetMessage = () => { setSubjectEdit(null); setBodyEdit(null); };

  const isMorningReport = selectedKey === "morning_report";
  const subject = subjectEdit ?? renderTemplate(selectedTemplate.default_subject, fields);
  const body = isMorningReport ? (catalog.latest_shift_analysis || "") : bodyEdit ?? renderTemplate(selectedTemplate.default_body, fields);

  const defaultSignature = activeSignatures.find(signature => signature.is_default);
  const selectedSignature = signatureChoice === "default" ? defaultSignature
    : signatureChoice === "none" ? undefined
      : activeSignatures.find(signature => String(signature.id) === signatureChoice);

  const includeOnpageReference = selectedKey === "after_hours_onpage" || selectedKey === "fiber_outage_onpage";
  const referenceDataQuery = useQuery({
    queryKey: ["operational-email-reference-data", includeOnpageReference],
    queryFn: () => api.get<ReferenceData>("/operational-email/reference-data", { params: includeOnpageReference ? { include_onpage: true } : {} }).then(response => response.data),
  });
  const referenceData: ReferenceData = referenceDataQuery.data || { fiber_contacts: [], onpage_contacts: [], network_orders: [] };
  const networkOrderOptions = useMemo(() => referenceData.network_orders.map(order => ({
    value: String(order.id),
    label: `${order.circuit_network_order_id} · ${order.a_location} → ${order.z_location} · ${order.company}`,
  })), [referenceData.network_orders]);
  const routing = selectedTemplate.routing;
  const fiberMaintenance = routing === "company_contacts";
  const hasNetworkOrderSelector = selectedKey === "fiber_maintenance_notice" || selectedKey === "fiber_outage" || selectedKey === "fiber_outage_onpage";
  const onpageToOnly = routing === "to_only";
  const fiberOnpage = routing === "onpage_directory";
  const fiberOutageCompanyRouted = routing === "fiber_outage" && selectedNetworkOrderIds.length > 0;
  const groupedMaintenanceSource = maintenanceSourceGrouped && routing === "maintenance_follow_up";
  const groupedFiberOutageSource = fiberOutageSourceGrouped && routing === "fiber_follow_up";
  const toIsGlobalSender = routing === "fiber_outage" || routing === "fiber_follow_up";
  const groupedCompanyMessage = fiberMaintenance || fiberOutageCompanyRouted || groupedMaintenanceSource || groupedFiberOutageSource;
  const fiberToSender = toIsGlobalSender && !fiberOutageCompanyRouted && !groupedFiberOutageSource;
  const showOnpageSelector = onpageToOnly || fiberOnpage;
  const showFiberContactSelector = FIBER_BCC_TEMPLATE_KEYS.has(selectedKey);
  const contactOptions: ContactOption[] = useMemo(() => referenceData.fiber_contacts.map(contact => ({
    key: `fiber:${contact.id}`,
    label: `${contact.name} — ${contact.company} — ${contact.email}`,
    email: contact.email,
  })), [referenceData.fiber_contacts]);
  const onpageOptions: ContactOption[] = useMemo(() => referenceData.onpage_contacts.map(contact => ({
    key: `onpage:${contact.id}`,
    label: `${contact.department} — ${contact.email}`,
    email: contact.email,
  })), [referenceData.onpage_contacts]);
  // Contacts already in To are not offered for Bcc unless already selected.
  const fiberBccOptions = useMemo(() => {
    const selected = new Set(selectedContactKeys);
    const toRecipients = new Set(String(to || "").split(/[,;]/).map(email => email.trim().toLocaleLowerCase()).filter(Boolean));
    return contactOptions
      .filter(option => selected.has(option.key) || !toRecipients.has(option.email.toLocaleLowerCase()))
      .map(option => ({ value: option.key, label: option.label }));
  }, [contactOptions, selectedContactKeys, to]);

  const maintenanceQuery = useQuery({
    queryKey: ["operational-email-maintenance-notices"],
    queryFn: () => api.get<SourceNotice[]>("/operational-email/maintenance-notices").then(response => response.data),
    enabled: MAINTENANCE_FOLLOW_UPS.includes(selectedKey),
  });
  const fiberOutagesQuery = useQuery({
    queryKey: ["operational-email-fiber-outages"],
    queryFn: () => api.get<SourceNotice[]>("/operational-email/fiber-outages").then(response => response.data),
    enabled: FIBER_FOLLOW_UPS.includes(selectedKey),
  });
  const maintenanceSource = (maintenanceQuery.data || []).find(item => item.id === Number(maintenanceNoticeId));
  const fiberOutageSource = (fiberOutagesQuery.data || []).find(item => item.id === Number(fiberOutageId));

  const sendMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) => api.post<{ status: string; message?: string }>("/operational-email/send", payload).then(response => response.data),
    onSuccess: result => {
      toast(result.status === "sent"
        ? { tone: "success", title: "Email sent", message: result.message }
        : { tone: "danger", title: "Email not delivered", message: result.message || "Email delivery failed." });
      queryClient.invalidateQueries({ queryKey: HISTORY_KEY });
    },
    onError: error => toast({ tone: "danger", title: "Email not sent", message: getApiErrorMessage(error, "Email could not be sent.") }),
  });
  const scheduleMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) => api.post<{ message?: string; next_run_at?: string | null }>("/operational-email/schedule", payload).then(response => response.data),
    onSuccess: result => {
      toast({ tone: "success", title: "Email scheduled", message: result.message || `Next send: ${formatInChicago(result.next_run_at, undefined, "—")}.` });
      queryClient.invalidateQueries({ queryKey: SCHEDULED_KEY });
    },
    onError: error => toast({ tone: "danger", title: "Email not scheduled", message: getApiErrorMessage(error, "Email could not be scheduled.") }),
  });

  const composePayload = () => {
    const groupedSource = groupedMaintenanceSource || groupedFiberOutageSource;
    return {
      template_key: selectedKey,
      to: fiberMaintenance || fiberOutageCompanyRouted || groupedSource ? "" : to,
      ...(selectedTemplate.allows_cc ? { cc: groupedSource ? mergeSelectedAddresses(cc, autoParentCcEmailsRef.current, []) : cc } : {}),
      ...(selectedTemplate.allows_bcc ? { bcc: groupedSource ? mergeSelectedAddresses(bcc, autoParentBccEmailsRef.current, []) : bcc } : {}),
      subject,
      body,
      fields,
      ...(signatureChoice === "default"
        ? { use_default_signature: true }
        : signatureChoice === "none"
          ? { use_default_signature: false }
          : { signature_id: Number(signatureChoice), use_default_signature: false }),
      attachments: attachments.map(({ filename, content_type, content_base64 }) => ({ filename, content_type, content_base64 })),
      ...(selectedKey === "maintenance_complete" ? { maintenance_notice_id: Number(maintenanceNoticeId) } : {}),
      ...(selectedKey === "maintenance_start" || selectedKey === "maintenance_cancelled" ? { source_email_id: Number(maintenanceNoticeId) } : {}),
      ...(FIBER_FOLLOW_UPS.includes(selectedKey) ? { source_email_id: Number(fiberOutageId) } : {}),
    };
  };

  const submit = () => {
    const payload = composePayload();
    if (delivery.mode === "send") {
      sendMutation.mutate(payload);
      return;
    }
    try {
      const schedule = delivery.cadence === "once"
        ? { schedule_type: "once", scheduled_at: chicagoInputToIso(delivery.scheduledAt), timezone: "America/Chicago" }
        : {
            schedule_type: delivery.cadence,
            recurrence_time: delivery.time,
            recurrence_weekday: delivery.cadence === "weekly" ? delivery.weekday : undefined,
            timezone: "America/Chicago",
          };
      scheduleMutation.mutate({ ...payload, schedule });
    } catch (error) {
      toast({ tone: "danger", title: "Schedule time is invalid", message: error instanceof Error ? error.message : undefined });
    }
  };

  const addAttachments = async (files: FileList | null) => {
    if (!files?.length) return;
    try {
      const next = [...attachments, ...await Promise.all(Array.from(files).map(fileToAttachment))];
      if (next.length > 5) throw new Error("No more than five attachments may be added.");
      if (next.reduce((sum, item) => sum + (item.size_bytes || 0), 0) > 20 * 1024 * 1024) throw new Error("Combined attachments may not exceed 20 MiB.");
      setAttachments(next);
    } catch (error) {
      toast({ tone: "danger", title: "Attachment not added", message: error instanceof Error ? error.message : "Attachment could not be loaded." });
    }
  };

  const selectMaintenanceNotice = (id: string) => {
    setMaintenanceNoticeId(id);
    const noticeItem = (maintenanceQuery.data || []).find(item => item.id === Number(id));
    if (!noticeItem) return;
    const grouped = Boolean(noticeItem.grouped);
    setMaintenanceSourceGrouped(grouped);
    setFiberOutageSourceGrouped(false);
    const sourceFields: Record<string, string> = { ...(noticeItem.fields || {}) };
    if (!String(sourceFields.expected_impact || "").trim()) {
      sourceFields.expected_impact = [sourceFields.operational_impact, sourceFields.departmental_impact]
        .map(value => String(value || "").trim()).filter(Boolean).join("\n");
    }
    if (noticeItem.template_key === "fiber_maintenance_notice") {
      if (MAINTENANCE_FOLLOW_UPS.includes(selectedKey)) sourceFields.network_orders = fiberCircuitDetails(sourceFields);
      const route = [sourceFields.a_location, sourceFields.z_location].filter(Boolean).join(" to ");
      if (!sourceFields.site && route.length <= 200) sourceFields.site = route;
      if (selectedKey === "maintenance_complete") sourceFields.fiber_details = fiberMaintenanceDetails(sourceFields);
    } else if (selectedKey === "maintenance_complete") {
      sourceFields.fiber_details = "";
    }
    setFields(Object.fromEntries(selectedTemplate.fields.map(field => [
      field.key,
      field.key === "timezone"
        ? (catalog.timezone_abbreviation || "CST")
        : isDateTimePicker(field) ? dateTimePickerValue(String(sourceFields[field.key] || "")) : String(sourceFields[field.key] || ""),
    ])));
    if (selectedKey === "maintenance_start" || grouped) setTo((noticeItem.to || []).join(", "));
    else if (!to.trim()) setTo((noticeItem.to || []).join(", "));
    const parentCc = uniqueAddresses(noticeItem.cc || []);
    autoParentCcEmailsRef.current = parentCc;
    if (MAINTENANCE_FOLLOW_UPS.includes(selectedKey)) {
      setCc(grouped
        ? selectedTemplate.default_cc || ""
        : uniqueAddresses([...String(selectedTemplate.default_cc || "").split(/[,;]/), ...parentCc]).join(", "));
    } else if (!cc.trim()) setCc((noticeItem.cc || []).join(", "));
    const previousAutomaticBcc = uniqueAddresses([...autoBccEmailsRef.current, ...autoContactBccEmailsRef.current, ...autoParentBccEmailsRef.current]);
    const parentBcc = uniqueAddresses(noticeItem.bcc || []);
    setBcc(current => mergeSelectedAddresses(current, previousAutomaticBcc, grouped ? [] : parentBcc));
    autoBccEmailsRef.current = [];
    autoContactBccEmailsRef.current = [];
    autoParentBccEmailsRef.current = parentBcc;
    setSelectedContactKeys([]);
    resetMessage();
  };

  const selectFiberOutage = (id: string) => {
    setFiberOutageId(id);
    const outage = (fiberOutagesQuery.data || []).find(item => item.id === Number(id));
    if (!outage) return;
    const grouped = Boolean(outage.grouped);
    setFiberOutageSourceGrouped(grouped);
    setMaintenanceSourceGrouped(false);
    setFields(previous => {
      const inherited: Record<string, string> = {};
      selectedTemplate.fields.forEach(field => {
        if (field.key === "timezone") {
          inherited[field.key] = catalog.timezone_abbreviation || "CST";
        } else if (Object.prototype.hasOwnProperty.call(outage.fields || {}, field.key)) {
          const value = String(outage.fields[field.key] || "");
          inherited[field.key] = isDateTimePicker(field) ? dateTimePickerValue(value) : value;
        }
      });
      return { ...previous, ...inherited };
    });
    setTo(grouped ? uniqueAddresses(outage.to || []).join(", ") : selectedTemplate.default_to || catalog.sender_address || "");
    autoParentCcEmailsRef.current = uniqueAddresses(outage.cc || []);
    setCc(selectedTemplate.default_cc || "");
    const previousAutomaticBcc = uniqueAddresses([...autoBccEmailsRef.current, ...autoContactBccEmailsRef.current, ...autoParentBccEmailsRef.current]);
    const parentBcc = uniqueAddresses(outage.bcc || []);
    setBcc(current => mergeSelectedAddresses(current, previousAutomaticBcc, grouped ? [] : parentBcc));
    autoBccEmailsRef.current = [];
    autoParentBccEmailsRef.current = parentBcc;
    setSelectedContactKeys([]);
    setSelectedOnpageContactKeys([]);
    autoContactBccEmailsRef.current = [];
    autoOnpageToEmailsRef.current = [];
    resetMessage();
  };

  const updateAutomaticBcc = (networkEmails: string[], selectedEmails: string[]) => {
    const previous = uniqueAddresses([...autoBccEmailsRef.current, ...autoContactBccEmailsRef.current, ...autoParentBccEmailsRef.current]);
    const nextNetwork = uniqueAddresses(networkEmails);
    const nextSelected = uniqueAddresses(selectedEmails);
    const parentBcc = autoParentBccEmailsRef.current;
    setBcc(current => mergeSelectedAddresses(current, previous, [...nextNetwork, ...nextSelected, ...parentBcc]));
    autoBccEmailsRef.current = nextNetwork;
    autoContactBccEmailsRef.current = nextSelected;
  };

  const emailsFor = (keys: string[], options: ContactOption[]) => keys.flatMap(key => {
    const contact = options.find(option => option.key === key);
    return contact ? [contact.email] : [];
  });

  const selectDirectoryContacts = (keys: string[]) => {
    setSelectedContactKeys(keys);
    updateAutomaticBcc(autoBccEmailsRef.current, emailsFor(keys, contactOptions));
  };

  const selectOnpageContacts = (keys: string[]) => {
    setSelectedOnpageContactKeys(keys);
    const selectedEmails = emailsFor(keys, onpageOptions);
    setTo(mergeSelectedAddresses(to, autoOnpageToEmailsRef.current, selectedEmails));
    autoOnpageToEmailsRef.current = selectedEmails;
  };

  const selectNetworkOrders = (ids: string[], restoreAssociatedGroup = false) => {
    const nextSelection = uniqueAddresses(ids);
    const previousSelection = new Set(selectedNetworkOrderIds);
    const nextSelectionSet = new Set(nextSelection);
    const excluded = new Set(excludedNetworkOrderIds);
    const roots = new Set(restoreAssociatedGroup ? nextSelection : selectedNetworkOrderRootIds);
    if (restoreAssociatedGroup) {
      includeImmediateAssociatedNetworkOrderIds(nextSelection, referenceData.network_orders).forEach(id => excluded.delete(id));
    } else {
      const newlySelected = nextSelection.filter(id => !previousSelection.has(id));
      newlySelected.forEach(id => { roots.add(id); excluded.delete(id); });
      includeImmediateAssociatedNetworkOrderIds(newlySelected, referenceData.network_orders).forEach(id => excluded.delete(id));
      selectedNetworkOrderIds.forEach(id => {
        if (!nextSelectionSet.has(id)) {
          roots.delete(id);
          excluded.add(id);
        }
      });
    }
    const rootIds = Array.from(roots);
    const oneHopGroup = includeImmediateAssociatedNetworkOrderIds(rootIds, referenceData.network_orders);
    const relevantExclusions = new Set(oneHopGroup.filter(id => excluded.has(id) && !roots.has(id)));
    const expandedIds = oneHopGroup.filter(id => !relevantExclusions.has(id));
    setSelectedNetworkOrderRootIds(rootIds);
    setExcludedNetworkOrderIds(Array.from(relevantExclusions));
    setSelectedNetworkOrderIds(expandedIds);
    const orders = expandedIds.flatMap(id => {
      const order = referenceData.network_orders.find(record => String(record.id) === id);
      return order ? [order] : [];
    });
    const aLocations = uniqueAddresses(orders.map(order => order.a_location));
    const zLocations = uniqueAddresses(orders.map(order => order.z_location));
    const orderIds = uniqueAddresses(orders.map(order => order.circuit_network_order_id));
    const companySet = new Set(uniqueAddresses(orders.map(order => order.company)).map(company => company.toLocaleLowerCase()));
    const matchingContacts = referenceData.fiber_contacts.filter(contact => companySet.has(contact.company.toLocaleLowerCase()));
    const companyRouted = selectedKey === "fiber_outage" && expandedIds.length > 0;
    if (fiberMaintenance) {
      setTo(uniqueAddresses(matchingContacts.map(contact => contact.email)).join(", "));
    } else if (selectedKey === "fiber_outage") {
      if (companyRouted) {
        const companyEmails = uniqueAddresses(matchingContacts.map(contact => contact.email));
        const companyEmailSet = new Set(companyEmails.map(email => email.toLocaleLowerCase()));
        const remainingBccKeys = selectedContactKeys.filter(key => {
          const contact = contactOptions.find(option => option.key === key);
          return contact && !companyEmailSet.has(contact.email.toLocaleLowerCase());
        });
        setSelectedContactKeys(remainingBccKeys);
        setTo(companyEmails.join(", "));
        updateAutomaticBcc([], emailsFor(remainingBccKeys, contactOptions));
      } else {
        setTo(selectedTemplate.default_to || catalog.sender_address || "");
        updateAutomaticBcc([], autoContactBccEmailsRef.current);
      }
    } else {
      updateAutomaticBcc([], autoContactBccEmailsRef.current);
    }

    const inherited: Record<string, string> = {
      network_order_ids: rootIds.join(", "),
      excluded_network_order_ids: Array.from(relevantExclusions).join(", "),
      network_orders: fiberMaintenance
        ? orders.map(order => `${order.circuit_network_order_id} — A: ${order.a_location} → Z: ${order.z_location}`).join("\n")
        : orderIds.join("\n"),
    };
    if (selectedTemplate.fields.some(field => field.key === "a_location")) inherited.a_location = aLocations.join("; ");
    if (selectedTemplate.fields.some(field => field.key === "z_location")) inherited.z_location = zLocations.join("; ");
    setFields(previous => ({ ...previous, ...inherited }));
    resetMessage();
  };

  const updateTemplateField = (field: TemplateField, value: string) => {
    if (field.key === "network_orders" && hasNetworkOrderSelector) {
      const pastedIds = uniqueAddresses(value.split(/[,;\r\n]+/));
      const matches = pastedIds.map(orderId => referenceData.network_orders.filter(
        order => order.circuit_network_order_id.trim().toLocaleLowerCase() === orderId.toLocaleLowerCase(),
      ));
      if (pastedIds.length && matches.every(orders => orders.length === 1)) {
        selectNetworkOrders(matches.map(orders => String(orders[0].id)), true);
        return;
      }
    }
    setFields(previous => ({ ...previous, [field.key]: value }));
  };

  // Linked follow-ups keep the source's details and allow only their own fields.
  const isFieldReadOnly = (key: string) => key === "timezone"
    || (fiberOutageCompanyRouted && key === "network_orders")
    || (groupedMaintenanceSource && selectedKey === "maintenance_start")
    || (selectedKey === "maintenance_cancelled" && Boolean(maintenanceNoticeId) && key !== "cancellation_reason")
    || (selectedKey === "maintenance_complete" && Boolean(maintenanceNoticeId) && !["completion_time", "work_performed", "service_status", "follow_up"].includes(key))
    || (FIBER_FOLLOW_UPS.includes(selectedKey) && Boolean(fiberOutageId)
      && !(selectedKey === "fiber_outage_update"
        ? ["update_time", "update_details", "restoration_estimate", "next_update"].includes(key)
        : ["resolution_time", "resolution_details", "follow_up"].includes(key)));

  const toLabel = fiberMaintenance || fiberOutageCompanyRouted ? "To · selected companies' Fiber contacts"
    : groupedFiberOutageSource || groupedMaintenanceSource ? "To · source companies' recipients"
      : fiberOnpage ? "To · ONPAGE contacts" : fiberToSender ? "To · Global From" : "To";
  const ccLabel = fiberMaintenance || fiberOutageCompanyRouted ? "Cc · Global From always included"
    : groupedMaintenanceSource || groupedFiberOutageSource ? "Cc · per-company source Cc retained" : fiberOnpage ? "Cc · Global From" : "Cc";
  const groupedSourceCount = maintenanceSourceGrouped ? maintenanceSource?.company_count || 1 : fiberOutageSource?.company_count || 1;
  const visibleFields = selectedTemplate.fields.filter(field => field.visible !== false);
  const busy = sendMutation.isPending || scheduleMutation.isPending;
  const chooseTemplate = (key: string) => edited.current ? setPendingTemplate(key) : onSelectTemplate(key);

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
      <Dialog open={pendingTemplate !== null} onClose={() => setPendingTemplate(null)} size="sm" title="Discard this draft?"
        description="Changing the template starts a new draft. Your edits to this message will be lost."
        footer={<>
          <Button variant="ghost" onClick={() => setPendingTemplate(null)}>Keep editing</Button>
          <Button variant="danger" onClick={() => pendingTemplate && onSelectTemplate(pendingTemplate)}>Discard and switch</Button>
        </>} />
      {/* Any change event in the draft column marks it edited; the template picker sits outside it. */}
      <div className="grid gap-5" onChange={() => { edited.current = true; }}>
        {MAINTENANCE_FOLLOW_UPS.includes(selectedKey) && (
          <SourcePanel label="Sent Maintenance or Fiber Maintenance notification" query={maintenanceQuery} value={maintenanceNoticeId} onChange={selectMaintenanceNotice}
            empty="No successfully sent maintenance or Fiber Maintenance notifications are available."
            describe={item => `${item.template_key === "fiber_maintenance_notice" ? "Fiber Maintenance" : "Maintenance"}${item.grouped ? ` · ${item.company_count} companies` : ""} · ${formatInChicago(item.sent_at, undefined, "—")} · ${item.template_key === "fiber_maintenance_notice" ? item.fields?.network_orders || item.subject : item.subject}`} />
        )}
        {FIBER_FOLLOW_UPS.includes(selectedKey) && (
          <SourcePanel label="Sent fiber outage notification" query={fiberOutagesQuery} value={fiberOutageId} onChange={selectFiberOutage}
            empty="No successfully sent fiber outage notices are available."
            describe={item => `${item.grouped ? `${item.company_count} companies · ` : ""}${formatInChicago(item.sent_at, undefined, "—")} · ${item.subject}`} />
        )}

        {hasNetworkOrderSelector && (
          <Panel title="Circuits" description="Selecting a circuit adds its immediate associations only. Uncheck any that the work does not affect; up to 50 circuits per send.">
            <div className="grid gap-3">
              <SearchableMultiSelect label="Network Orders/Circuit IDs" options={networkOrderOptions} value={selectedNetworkOrderIds}
                onChange={ids => selectNetworkOrders(ids)} disabled={referenceDataQuery.isLoading || referenceDataQuery.isError}
                placeholder={referenceDataQuery.isLoading ? "Loading circuits…" : "Choose circuits"} noOptionsMessage="No Network Orders/Circuit IDs match that search." />
              {referenceDataQuery.isError && (
                <Notice tone="warning">{fiberMaintenance ? "Reference data could not be loaded. Fiber Maintenance requires configured Network Orders and company contacts." : "Reference lists could not be loaded. You can enter all details and Bcc recipients manually."}</Notice>
              )}
              {referenceDataQuery.isSuccess && !referenceData.network_orders.length && (
                <Notice tone="warning">{fiberMaintenance ? "No Network Orders/Circuit IDs are configured. Add the records and company contacts in Admin before sending." : "No Network Orders/Circuit IDs are configured. Enter the order, locations, and contacts manually."}</Notice>
              )}
              <p className="text-[11px] leading-5 text-fg-muted">
                {fiberMaintenance
                  ? "Each selected company gets its own email with only its circuits and A/Z locations: its Fiber contacts in To, Global From plus the Cc list in Cc. Every selected company needs at least one Fiber email contact."
                  : fiberOnpage
                    ? "Selecting records or pasting configured IDs fills Network Orders/Circuit IDs. Enter the nearest crossroads in Location; Fiber contacts stay separate from the ONPAGE To recipients."
                    : "Selected circuits send a separate outage email to each company's Fiber contacts with only that company's circuits, Global From on Cc. Location is entered by hand; use Bcc for anyone else."}
                {" "}You can also paste configured IDs into the Network Orders/Circuit IDs field to select them.
              </p>
            </div>
          </Panel>
        )}

        {visibleFields.length > 0 && (
          <Panel title="Details">
            <div className="grid gap-3 sm:grid-cols-2">
              {visibleFields.map(field => (
                <TemplateFieldInput key={field.key} field={field} value={fields[field.key] || ""} readOnly={isFieldReadOnly(field.key)}
                  onChange={value => updateTemplateField(field, value)} />
              ))}
            </div>
          </Panel>
        )}

        <Panel title="Recipients">
          <div className="grid gap-3">
            {showOnpageSelector && (
              <Field label="ONPAGE contacts" hint={referenceDataQuery.isSuccess && !onpageOptions.length ? "No ONPAGE contacts are configured." : "Added to To."}>
                <SearchableMultiSelect label="ONPAGE contacts" options={onpageOptions.map(option => ({ value: option.key, label: option.label }))}
                  value={selectedOnpageContactKeys} onChange={selectOnpageContacts} disabled={!onpageOptions.length} placeholder="Choose ONPAGE contacts" />
              </Field>
            )}
            {showFiberContactSelector && (
              <Field label="Fiber contacts for Bcc" hint={referenceDataQuery.isSuccess && !contactOptions.length ? "No Fiber contacts are configured. Enter Bcc recipients by hand." : "Search by name, company, or email; contacts already in To are not listed."}>
                <SearchableMultiSelect label="Fiber contacts for Bcc" options={fiberBccOptions} value={selectedContactKeys} onChange={selectDirectoryContacts}
                  disabled={!contactOptions.length} placeholder="Choose Fiber contacts" noOptionsMessage="No Fiber contacts match that search." />
              </Field>
            )}
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={toLabel} required className={selectedTemplate.allows_cc ? "" : "sm:col-span-2"}>
                <Input value={to} onChange={event => setTo(event.target.value)} readOnly={fiberToSender || fiberOnpage || groupedCompanyMessage}
                  placeholder="person@example.com, team@example.com" className={READ_ONLY} />
              </Field>
              {selectedTemplate.allows_cc && (
                <Field label={ccLabel}>
                  <Input value={cc} onChange={event => setCc(event.target.value)} readOnly={fiberOnpage} className={READ_ONLY} />
                </Field>
              )}
              {selectedTemplate.allows_bcc && (
                <Field label="Bcc" hint="Hidden from other recipients." className="sm:col-span-2">
                  <Input value={bcc} onChange={event => setBcc(event.target.value)} />
                </Field>
              )}
            </div>
            {selectedTemplate.allows_bcc && selectedTemplate.circuit_scoped_bcc && (!MAINTENANCE_FOLLOW_UPS.includes(selectedKey) || groupedMaintenanceSource) && (
              <p className="text-[11px] leading-5 text-fg-muted">Bcc recipients see circuit details only for circuits of their own Fiber-contact company. Each other Bcc address gets one circuit-free copy per grouped send, with Global From in To.</p>
            )}
          </div>
        </Panel>

        <Panel title="Message">
          <div className="grid gap-3">
            {fiberMaintenance && <Notice tone="info">Subject and message are previews of the full selection. Each company's email includes only its own circuits and A/Z details; contact names and phone numbers are not filled in. Administrators edit the wording under Template defaults.</Notice>}
            {fiberOutageCompanyRouted && <Notice tone="info">Sent separately to each selected company's Fiber contacts with only that company's circuits. Global From is always on Cc.</Notice>}
            {(groupedMaintenanceSource || groupedFiberOutageSource) && (
              <Notice tone="info">The source {maintenanceSourceGrouped ? "maintenance" : "outage"} notice went to {groupedSourceCount} companies. This follow-up is sent once per successful company delivery with that company's details and recipients; source Cc and Bcc are kept per company.</Notice>
            )}
            <Field label="Subject" required>
              <Input value={subject} maxLength={500} readOnly={groupedCompanyMessage} onChange={event => setSubjectEdit(event.target.value)} className={READ_ONLY} />
            </Field>
            <Field label={isMorningReport ? "Latest Global Dashboard shift analysis" : "Message"} required={!isMorningReport}
              hint={isMorningReport && <>Sent as stored in Global Dashboards{catalog.latest_shift_analysis_time ? ` (updated ${formatInChicago(catalog.latest_shift_analysis_time)})` : ""} and refreshed again at delivery.</>}>
              <Textarea value={body} maxLength={200000} rows={14} readOnly={isMorningReport || groupedCompanyMessage} onChange={event => setBodyEdit(event.target.value)}
                className={cx("font-mono leading-5", READ_ONLY)} />
            </Field>
            {isMorningReport && !String(catalog.latest_shift_analysis || "").trim() && <Notice tone="warning">No shift analysis is currently available.</Notice>}
            {selectedSignature && (
              <div className="border-l-2 border-accent-cyan pl-3 text-[11px] text-fg-muted">
                <p className="font-semibold text-fg-secondary">Signature · {selectedSignature.name}</p>
                <p className="mt-1 whitespace-pre-wrap">{selectedSignature.content}</p>
              </div>
            )}
          </div>
        </Panel>
      </div>

      <div className="grid gap-5 xl:sticky xl:top-5">
        <Panel title="Template">
          <div className="grid gap-2">
            <Select value={selectedKey} onChange={event => chooseTemplate(event.target.value)} aria-label="Email template">
              {templates.map(template => <option key={template.key} value={template.key}>{template.label}</option>)}
            </Select>
            <p className="text-[11px] leading-5 text-fg-muted">{selectedTemplate.description}</p>
            <p className="text-[11px] text-fg-muted">Changing the template starts a new draft.</p>
          </div>
        </Panel>

        <Panel title="Delivery">
          <div className="grid gap-3">
            {modes.length > 1 && <SegmentedControl label="Delivery" options={modes} value={delivery.mode} onChange={mode => setDelivery(current => ({ ...current, mode }))} />}
            {delivery.mode === "schedule" && (
              <div className="grid gap-3">
                <SegmentedControl label="Repeat" options={CADENCES} value={delivery.cadence} onChange={cadence => setDelivery(current => ({ ...current, cadence }))} />
                {delivery.cadence === "once" ? (
                  <Field label="Send at (Central)">
                    <Input type="datetime-local" value={delivery.scheduledAt} onChange={event => setDelivery(current => ({ ...current, scheduledAt: event.target.value }))} />
                  </Field>
                ) : (
                  <div className="grid grid-cols-2 gap-3">
                    {delivery.cadence === "weekly" && (
                      <Field label="Day">
                        <Select value={delivery.weekday} onChange={event => setDelivery(current => ({ ...current, weekday: Number(event.target.value) }))}>
                          {WEEKDAYS.map((day, index) => <option key={day} value={index}>{day}</option>)}
                        </Select>
                      </Field>
                    )}
                    <Field label="Time (Central)" className={delivery.cadence === "daily" ? "col-span-2" : ""}>
                      <Input type="time" value={delivery.time} onChange={event => setDelivery(current => ({ ...current, time: event.target.value }))} />
                    </Field>
                  </div>
                )}
              </div>
            )}

            <Field label="Signature">
              <Select value={signatureChoice} onChange={event => setSignatureChoice(event.target.value)}>
                <option value="default">Default{defaultSignature ? ` · ${defaultSignature.name}` : " · none configured"}</option>
                <option value="none">No signature</option>
                {activeSignatures.map(signature => <option key={signature.id} value={signature.id}>{signature.name}{signature.is_default ? " · default" : ""}</option>)}
              </Select>
            </Field>

            {selectedTemplate.allows_attachments && (
              <Field label={<span className="inline-flex items-center gap-1.5"><Paperclip className="size-3.5" aria-hidden />Attachments</span>} hint="Up to 5 files, 5 MiB each, 20 MiB total.">
                <FileInput multiple onChange={event => { void addAttachments(event.target.files); event.target.value = ""; }} />
              </Field>
            )}
            {attachments.length > 0 && (
              <ul className="grid gap-1">
                {attachments.map((file, index) => (
                  <li key={`${file.filename}-${index}`} className="flex items-center justify-between gap-2 text-[11px] text-fg-secondary">
                    <span className="min-w-0 truncate">{file.filename} · {((file.size_bytes || 0) / 1024 / 1024).toFixed(2)} MiB</span>
                    <Button size="icon-sm" variant="ghost" icon={X} aria-label={`Remove ${file.filename}`} onClick={() => setAttachments(previous => previous.filter((_item, itemIndex) => itemIndex !== index))} />
                  </li>
                ))}
              </ul>
            )}

            {modes.length === 0 ? <Notice>Your roles can view Operational Email but cannot send or schedule messages.</Notice> : (
              <Button variant="primary" icon={delivery.mode === "send" ? Send : CalendarClock} loading={busy}
                disabled={delivery.mode === "send" && !email} title={delivery.mode === "send" && !email ? EMAIL_OFF : undefined} onClick={submit}>
                {sendMutation.isPending ? "Sending…" : scheduleMutation.isPending ? "Scheduling…" : delivery.mode === "send" ? "Send email" : "Save schedule"}
              </Button>
            )}
            <p className="text-[11px] leading-5 text-fg-muted">Sent from the Global From address. Template and signature changes apply to new messages, not saved schedules.</p>
          </div>
        </Panel>
      </div>
    </div>
  );
}

/** Picker for the sent notice a follow-up links to. */
function SourcePanel({ label, query, value, onChange, empty, describe }: {
  label: string;
  query: { data?: SourceNotice[]; isLoading: boolean; isError: boolean; error: unknown };
  value: string;
  onChange: (id: string) => void;
  empty: string;
  describe: (item: SourceNotice) => string;
}) {
  const items = query.data ?? [];
  return (
    <Panel title="Source notice" description="Details, recipients, and circuits carry over from the notice this follows up.">
      <div className="grid gap-2">
        <Field label={label} required>
          <Select value={value} onChange={event => onChange(event.target.value)} disabled={query.isLoading || !items.length}>
            <option value="">{query.isLoading ? "Loading…" : "Select a sent notice"}</option>
            {items.map(item => <option key={item.id} value={item.id}>{describe(item)}</option>)}
          </Select>
        </Field>
        {query.isError && <Notice tone="danger">{getApiErrorMessage(query.error, "Sent notices could not be loaded.")}</Notice>}
        {!query.isLoading && !query.isError && !items.length && <p className="text-[11px] text-fg-muted">{empty}</p>}
      </div>
    </Panel>
  );
}

function TemplateFieldInput({ field, value, onChange, readOnly }: {
  field: TemplateField; value: string; onChange: (value: string) => void; readOnly: boolean;
}) {
  const inputType = field.picker_type || field.input_type || "text";
  return (
    <Field label={field.label} required={field.required} className={field.multiline ? "sm:col-span-2" : ""}>
      {field.options ? (
        <Select value={value} disabled={readOnly} required={field.required} onChange={event => onChange(event.target.value)}>
          <option value="">Select an option</option>
          {field.options.map(option => <option key={option} value={option}>{option}</option>)}
        </Select>
      ) : field.multiline ? (
        <Textarea value={value} maxLength={field.max_length} readOnly={readOnly} required={field.required} rows={3} onChange={event => onChange(event.target.value)} className={READ_ONLY} />
      ) : (
        <Input type={inputType} maxLength={inputType === "datetime-local" ? undefined : field.max_length} value={value} readOnly={readOnly}
          required={field.required} onChange={event => onChange(event.target.value)} className={READ_ONLY} />
      )}
    </Field>
  );
}
