using System.Text.Json.Serialization;

namespace NocIfc.Application.Features.OperationalEmail;

public sealed record OperationalEmailTemplateField(
    [property: JsonPropertyName("key")] string Key,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("required")] bool Required,
    [property: JsonPropertyName("max_length")] int MaxLength,
    [property: JsonPropertyName("options"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Options = null,
    [property: JsonPropertyName("multiline"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Multiline = null,
    [property: JsonPropertyName("visible"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Visible = null,
    [property: JsonPropertyName("input_type"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? InputType = null,
    [property: JsonPropertyName("picker_type"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PickerType = null);

// How a template chooses To/Cc/Bcc. OperationalEmailSendCommands.ResolveRecipients implements each value.
public enum OperationalEmailRouting
{
    Manual,              // Typed recipients, falling back to the template's saved defaults.
    ToOnly,              // After-Hours ONPAGE: To only; Cc and Bcc are rejected.
    OnpageDirectory,     // Fiber Outage ONPAGE: To from the ONPAGE directory, Global From in Cc.
    CompanyContacts,     // Fiber Maintenance: one message per circuit company, Global From plus extra Cc.
    FiberOutage,         // Company contacts when circuits are selected; otherwise Global From in To.
    FiberFollowUp,       // Grouped source recipients; otherwise Global From in To. Source BCC is kept.
    MaintenanceFollowUp, // Source recipients plus default Cc. Source BCC is kept.
}

public sealed record OperationalEmailTemplateDefinition(
    string Key,
    string Label,
    string Description,
    bool AllowsBcc,
    bool AllowsCc,
    bool AllowsAttachments,
    IReadOnlyList<OperationalEmailTemplateField> Fields,
    string DefaultSubject,
    string DefaultBody,
    IReadOnlyList<string> SourceTemplateKeys,
    OperationalEmailRouting Routing,
    // BCC recipients see only circuits of companies they are a Fiber contact for (carrier confidentiality).
    bool CircuitScopedBcc,
    bool NetworkOrderAutofill = false,
    string? LiveSource = null,
    // Fields an operator may change when a follow-up fans out across a grouped source; the rest are inherited.
    IReadOnlyList<string>? LinkedEditableFields = null)
{
    // To is always the active Global From address unless circuit companies route the message.
    public bool ToIsGlobalSender => Routing is OperationalEmailRouting.FiberOutage or OperationalEmailRouting.FiberFollowUp;
}

public static class OperationalEmailTemplateCatalog
{
    public const string FiberMaintenanceKey = "fiber_maintenance_notice";
    public const string FiberOnpageKey = "fiber_outage_onpage";
    public const string MaintenanceStartKey = "maintenance_start";
    public static readonly string[] MaintenanceSourceKeys = ["maintenance_notice", FiberMaintenanceKey];
    // Fiber Outage ONPAGE is a one-shot page: outage updates and resolutions follow only Fiber Outage.
    public static readonly string[] FiberOutageSourceKeys = ["fiber_outage"];

    public static IReadOnlyList<OperationalEmailTemplateDefinition> All { get; } = Build();

    public static OperationalEmailTemplateDefinition? Find(string key) =>
        All.FirstOrDefault(template => template.Key == key);

    private static IReadOnlyList<OperationalEmailTemplateDefinition> Build() =>
    [
        Template("maintenance_notice", "Maintenance Notification",
            "Notify stakeholders of planned work, change department, risk, disruption, and expected impact.",
            true, true, false,
            [
                Field("ticket_title", "Ticket title", true, 250),
                Field("site", "Site / service", true, 200),
                Field("work_scope", "Planned work", true, 2000),
                Field("start_time", "Maintenance start", true, 40, inputType: "datetime-local"),
                Field("end_time", "Expected completion", true, 40, inputType: "datetime-local"),
                Field("timezone", "Application time zone", false, 80, visible: false),
                Field("impact", "Risk", true, 20, options: ["None", "Low", "Medium", "High"]),
                Field("disruption", "Disruption", true, 40, options: ["Non-Disruptive", "Potentially Disruptive", "Disruptive"]),
                Field("change_department", "Department performing the change", true, 80, options: ["IT Network", "The Network Operations Center"]),
                Field("expected_impact", "Expected impact", false, 4096, multiline: true),
                Field("operational_impact", "Legacy operational impact", false, 4096, multiline: true, visible: false),
                Field("departmental_impact", "Legacy departmental impact", false, 4096, multiline: true, visible: false),
                Field("contact", "Operations contact", false, 500),
                Field("reference", "Ticket / change reference", false, 200),
            ],
            "PLANNED MAINTENANCE — {{ticket_title}}",
            "PLANNED MAINTENANCE NOTIFICATION\n\nTicket title: {{ticket_title}}\nSite / service: {{site}}\nPlanned work: {{work_scope}}\nMaintenance window: {{start_time}} to {{end_time}} {{timezone}}\nRisk: {{impact}}\nDisruption: {{disruption}}\nDepartment performing the change: {{change_department}}\nExpected impact: {{expected_impact}}\nOperations contact: {{contact}}\nReference: {{reference}}\n\nPlease contact the Network Operations Center with questions or concerns.",
            routing: OperationalEmailRouting.Manual),

        Template(FiberMaintenanceKey, "Fiber Maintenance Notification",
            "Notify recipients about planned fiber work between A and Z endpoints.",
            false, true, false,
            [
                Field("ticket_title", "Ticket title", true, 250),
                Field("network_order_ids", "Selected network-order record IDs", false, 2000, visible: false),
                Field("excluded_network_order_ids", "Manually unselected associated record IDs", false, 2000, visible: false),
                Field("circuit_ids", "Legacy circuit IDs", false, 1000, visible: false),
                Field("network_orders", "Network Orders/Circuit IDs and A/Z locations", false, 40000, multiline: true),
                Field("a_location", "A location", false, 20000, multiline: true, visible: false),
                Field("z_location", "Z location", false, 20000, multiline: true, visible: false),
                Field("work_scope", "Planned fiber work", true, 2000),
                Field("start_time", "Maintenance start", true, 40, inputType: "datetime-local"),
                Field("end_time", "Expected completion", true, 40, inputType: "datetime-local"),
                Field("timezone", "Application time zone", false, 8, visible: false),
                Field("impact", "Risk", true, 20, options: ["None", "Low", "Medium", "High"]),
                Field("disruption", "Disruption", true, 40, options: ["Non-Disruptive", "Potentially Disruptive", "Disruptive"]),
                Field("mop_type", "MOP Type", false, 80, options: ["Demand", "Standard", "Emergency"]),
                Field("expected_impact", "Expected impact", false, 2000, multiline: true),
                Field("departmental_impact", "Legacy departmental impact", false, 2000, multiline: true, visible: false),
                Field("contact", "Fiber contact information", false, 2000, multiline: true),
                Field("reference", "Ticket / change reference", false, 200),
            ],
            "FIBER MAINTENANCE — {{ticket_title}}",
            "FIBER MAINTENANCE NOTIFICATION\n\nTicket title: {{ticket_title}}\nNetwork Orders/Circuit IDs and A/Z locations:\n{{network_orders}}\nPlanned work: {{work_scope}}\nMaintenance window: {{start_time}} to {{end_time}} {{timezone}}\nRisk: {{impact}}\nDisruption: {{disruption}}\nMOP Type: {{mop_type}}\nExpected impact: {{expected_impact}}\nFiber contact information: {{contact}}\nTicket / change reference: {{reference}}",
            routing: OperationalEmailRouting.CompanyContacts,
            networkOrderAutofill: true),

        Template(MaintenanceStartKey, "Maintenance Start",
            "Notify recipients when a previously announced Maintenance or Fiber Maintenance window begins.",
            true, true, false,
            [
                Field("ticket_title", "Ticket title", false, 250),
                Field("site", "Site / service", false, 200),
                Field("work_scope", "Planned work", false, 2000),
                Field("start_time", "Scheduled maintenance start", false, 120, pickerType: "datetime-local"),
                Field("end_time", "Expected completion", false, 120, pickerType: "datetime-local"),
                Field("timezone", "Application time zone", false, 80, visible: false),
                Field("impact", "Risk", false, 2000),
                Field("disruption", "Disruption", false, 40),
                Field("operational_impact", "Legacy operational impact", false, 4096, multiline: true, visible: false),
                Field("change_department", "Department performing the change", false, 80),
                Field("departmental_impact", "Legacy departmental impact", false, 4096, multiline: true, visible: false),
                Field("network_orders", "Network Orders/Circuit IDs and A/Z locations", false, 70000, multiline: true),
                Field("a_location", "A location", false, 20000, multiline: true, visible: false),
                Field("z_location", "Z location", false, 20000, multiline: true, visible: false),
                Field("mop_type", "MOP Type", false, 80),
                Field("expected_impact", "Expected impact", false, 4096, multiline: true),
                Field("contact", "Operations/Fiber contact", false, 2000, multiline: true),
                Field("reference", "Ticket / change reference", false, 200),
            ],
            "MAINTENANCE STARTED — {{ticket_title}}",
            "MAINTENANCE START NOTIFICATION\n\nTicket title: {{ticket_title}}\nSite / service: {{site}}\nPlanned work: {{work_scope}}\nScheduled maintenance window: {{start_time}} to {{end_time}} {{timezone}}\nNetwork Orders/Circuit IDs and A/Z locations:\n{{network_orders}}\nRisk: {{impact}}\nDisruption: {{disruption}}\nDepartment performing the change: {{change_department}}\nMOP Type: {{mop_type}}\nExpected impact: {{expected_impact}}\nContact: {{contact}}\nTicket / change reference: {{reference}}\n\nThis notification confirms the scheduled maintenance has started.",
            MaintenanceSourceKeys,
            routing: OperationalEmailRouting.MaintenanceFollowUp,
            circuitScopedBcc: true,
            networkOrderAutofill: true),

        Template("maintenance_complete", "Maintenance Complete",
            "Close out a previously sent maintenance notification.",
            true, true, false,
            [
                Field("ticket_title", "Ticket title", false, 250),
                Field("site", "Site / service", false, 200),
                Field("work_scope", "Planned work", false, 2000),
                Field("network_orders", "Network Orders/Circuit IDs and A/Z locations", false, 70000, multiline: true),
                Field("start_time", "Original maintenance start", false, 120, pickerType: "datetime-local"),
                Field("end_time", "Original expected completion", false, 120, pickerType: "datetime-local"),
                Field("timezone", "Application time zone", false, 80, visible: false),
                Field("impact", "Original risk", false, 2000),
                Field("disruption", "Disruption", false, 40),
                Field("expected_impact", "Expected impact", false, 4096, multiline: true),
                Field("operational_impact", "Legacy operational impact", false, 4096, multiline: true, visible: false),
                Field("departmental_impact", "Legacy departmental impact", false, 4096, multiline: true, visible: false),
                Field("contact", "Operations contact", false, 500),
                Field("reference", "Ticket / change reference", false, 200),
                Field("completion_time", "Actual completion", true, 120, pickerType: "datetime-local"),
                Field("work_performed", "Work performed", true, 2000),
                Field("service_status", "Service status", true, 500),
                Field("follow_up", "Follow-up notes", false, 2000),
                Field("fiber_details", "Fiber maintenance details", false, 70000, multiline: true, visible: false),
            ],
            "MAINTENANCE COMPLETE — {{site}} — {{completion_time}}",
            "MAINTENANCE COMPLETE\n\nTicket title: {{ticket_title}}\nSite / service: {{site}}\nWork performed: {{work_performed}}\nOriginal maintenance window: {{start_time}} to {{end_time}} {{timezone}}\nRisk: {{impact}}\nDisruption: {{disruption}}\nExpected impact: {{expected_impact}}\nActual completion: {{completion_time}}\nService status: {{service_status}}\nFollow-up notes: {{follow_up}}\nTicket / change reference: {{reference}}\n{{fiber_details}}\nThis message closes the previously issued maintenance notification.",
            MaintenanceSourceKeys,
            routing: OperationalEmailRouting.MaintenanceFollowUp,
            circuitScopedBcc: true,
            linkedEditableFields: ["completion_time", "work_performed", "service_status", "follow_up"]),

        Template("outage_dispatch", "Outage — Request Technician Dispatch",
            "Request field technician dispatch for an active service outage.",
            true, true, false,
            [
                Field("site", "Site", true, 200),
                Field("system", "System / circuit", true, 250),
                Field("outage_start", "Outage start", true, 120, pickerType: "datetime-local"),
                Field("timezone", "Application time zone", false, 80, visible: false),
                Field("impact", "Service impact", true, 2000),
                Field("priority", "Priority", true, 40),
                Field("dispatch_action", "Requested technician action", true, 2000),
                Field("contact", "On-site contact", false, 500),
                Field("reference", "Ticket / incident reference", false, 200),
            ],
            "TECH DISPATCH REQUEST — {{priority}} — {{site}} — {{system}}",
            "TECHNICIAN DISPATCH REQUEST\n\nPriority: {{priority}}\nSite: {{site}}\nSystem / circuit: {{system}}\nOutage start: {{outage_start}} {{timezone}}\nService impact: {{impact}}\nRequested action: {{dispatch_action}}\nOn-site contact: {{contact}}\nTicket / incident reference: {{reference}}\n\nPlease confirm dispatch and provide an estimated arrival time.",
            routing: OperationalEmailRouting.Manual),

        Template("fiber_outage", "Fiber Outage",
            "Notify each selected circuit company's Fiber contacts about an outage.",
            true, true, false,
            [
                Field("site", "Location", true, 250),
                Field("circuit", "Legacy circuit/segment", false, 250, visible: false),
                Field("provider", "Legacy provider", false, 200, visible: false),
                Field("network_order_ids", "Selected network-order record IDs", false, 2000, visible: false),
                Field("excluded_network_order_ids", "Manually unselected associated record IDs", false, 2000, visible: false),
                Field("network_orders", "Network Orders/Circuit IDs", false, 20000, multiline: true),
                Field("contact", "Fiber contact information", false, 2000, multiline: true),
                Field("outage_start", "Outage start", true, 120, pickerType: "datetime-local"),
                Field("timezone", "Application time zone", false, 80, visible: false),
                Field("impact", "Service impact", true, 2000),
                Field("restoration_estimate", "Legacy estimated restoration", false, 120, visible: false),
                Field("requested_action", "Legacy requested action", false, 2000, visible: false),
                Field("reference", "Ticket / carrier reference", false, 200),
            ],
            "FIBER OUTAGE — {{site}}",
            "FIBER OUTAGE NOTIFICATION\n\nLocation: {{site}}\nNetwork Orders/Circuit IDs: {{network_orders}}\nFiber contact information: {{contact}}\nOutage start: {{outage_start}} {{timezone}}\nService impact: {{impact}}\nTicket / carrier reference: {{reference}}",
            routing: OperationalEmailRouting.FiberOutage,
            circuitScopedBcc: true,
            networkOrderAutofill: true),

        Template("fiber_outage_update", "Fiber Outage Follow-up",
            "Send a progress update linked to a successfully sent fiber outage ticket.",
            true, true, false,
            [
                Field("site", "Location", false, 250),
                Field("circuit", "Legacy circuit/segment", false, 250, visible: false),
                Field("provider", "Legacy provider", false, 200, visible: false),
                Field("network_orders", "Network Orders/Circuit IDs", false, 2000, multiline: true),
                Field("contact", "Fiber contact information", false, 2000, multiline: true),
                Field("outage_start", "Outage start", false, 120, pickerType: "datetime-local"),
                Field("timezone", "Application time zone", false, 8, visible: false),
                Field("impact", "Service impact", false, 2000),
                Field("requested_action", "Legacy requested action", false, 2000, visible: false),
                Field("reference", "Ticket / carrier reference", false, 200),
                Field("update_time", "Update time", true, 120, pickerType: "datetime-local"),
                Field("current_status", "Legacy current status", false, 120, visible: false),
                Field("update_details", "Progress update", true, 3000, multiline: true),
                Field("restoration_estimate", "Updated restoration estimate", false, 120, pickerType: "datetime-local"),
                Field("next_update", "Next update", false, 500, pickerType: "datetime-local"),
            ],
            "FIBER OUTAGE UPDATE — {{site}}",
            "FIBER OUTAGE PROGRESS UPDATE\n\nLocation: {{site}}\nNetwork Orders/Circuit IDs: {{network_orders}}\nFiber contact information: {{contact}}\nOriginal outage start: {{outage_start}} {{timezone}}\nUpdate time: {{update_time}} {{timezone}}\nProgress update: {{update_details}}\nUpdated restoration estimate: {{restoration_estimate}}\nNext update: {{next_update}}\nTicket / carrier reference: {{reference}}",
            FiberOutageSourceKeys,
            routing: OperationalEmailRouting.FiberFollowUp,
            circuitScopedBcc: true,
            linkedEditableFields: ["update_time", "update_details", "restoration_estimate", "next_update"]),

        Template("fiber_outage_resolution", "Fiber Outage Resolution",
            "Send a restoration/resolution notice linked to a successfully sent fiber outage ticket.",
            true, true, false,
            [
                Field("site", "Location", false, 250),
                Field("circuit", "Legacy circuit/segment", false, 250, visible: false),
                Field("provider", "Legacy provider", false, 200, visible: false),
                Field("network_orders", "Network Orders/Circuit IDs", false, 2000, multiline: true),
                Field("contact", "Fiber contact information", false, 2000, multiline: true),
                Field("outage_start", "Outage start", false, 120, pickerType: "datetime-local"),
                Field("timezone", "Application time zone", false, 8, visible: false),
                Field("impact", "Original service impact", false, 2000),
                Field("requested_action", "Legacy requested action", false, 2000, visible: false),
                Field("reference", "Ticket / carrier reference", false, 200),
                Field("resolution_time", "Service restored at", true, 120, pickerType: "datetime-local"),
                Field("resolution_details", "Resolution details", true, 3000, multiline: true),
                Field("service_status", "Legacy service status", false, 500, visible: false),
                Field("follow_up", "Follow-up / monitoring plan", false, 2000, multiline: true),
            ],
            "FIBER OUTAGE RESOLVED — {{site}}",
            "FIBER SERVICE RESTORED\n\nLocation: {{site}}\nNetwork Orders/Circuit IDs: {{network_orders}}\nFiber contact information: {{contact}}\nOriginal outage start: {{outage_start}} {{timezone}}\nService restored at: {{resolution_time}} {{timezone}}\nResolution details: {{resolution_details}}\nFollow-up / monitoring plan: {{follow_up}}\nTicket / carrier reference: {{reference}}",
            FiberOutageSourceKeys,
            routing: OperationalEmailRouting.FiberFollowUp,
            circuitScopedBcc: true,
            linkedEditableFields: ["resolution_time", "resolution_details", "follow_up"]),

        Template(FiberOnpageKey, "Fiber Outage ONPAGE",
            "Send a fiber outage page to selected ONPAGE contacts, with the Global From address on Cc.",
            true, true, false,
            [
                Field("site", "Location", true, 250),
                Field("circuit", "Legacy circuit/segment", false, 250, visible: false),
                Field("provider", "Legacy provider", false, 200, visible: false),
                Field("network_order_ids", "Selected network-order record IDs", false, 2000, visible: false),
                Field("excluded_network_order_ids", "Manually unselected associated record IDs", false, 2000, visible: false),
                Field("network_orders", "Network Orders/Circuit IDs", false, 20000, multiline: true),
                Field("contact", "Fiber contact information", false, 2000, multiline: true),
                Field("outage_start", "Outage start", true, 120, pickerType: "datetime-local"),
                Field("timezone", "Application time zone", false, 80, visible: false),
                Field("impact", "Service impact", true, 2000),
                Field("restoration_estimate", "Legacy estimated restoration", false, 120, visible: false),
                Field("requested_action", "Legacy requested action", false, 2000, visible: false),
                Field("reference", "Ticket / carrier reference", false, 200),
                Field("rcount", "Rcount", false, 200),
                Field("maps_url", "Maps URL", false, 2000),
                Field("closest_hand_hole", "Closest Hand Hole", false, 250),
            ],
            "FIBER OUTAGE ONPAGE — {{site}}",
            "FIBER OUTAGE ONPAGE NOTIFICATION\n\nLocation: {{site}}\nNetwork Orders/Circuit IDs: {{network_orders}}\nRcount: {{rcount}}\nMaps URL: {{maps_url}}\nClosest Hand Hole: {{closest_hand_hole}}\nFiber contact information: {{contact}}\nOutage start: {{outage_start}} {{timezone}}\nService impact: {{impact}}\nTicket / carrier reference: {{reference}}",
            routing: OperationalEmailRouting.OnpageDirectory,
            circuitScopedBcc: true,
            networkOrderAutofill: true),
        Template("after_hours_onpage", "After-Hours ONPAGE",
            "Urgent after-hours page requiring acknowledgement and response.",
            false, false, false,
            [
                Field("site", "Site", true, 200),
                Field("severity", "Severity / priority", true, 40),
                Field("system", "Node / system", true, 250),
                Field("incident", "Incident / alert", false, 500),
                Field("impact", "Operational impact", true, 2000),
                Field("observed_at", "Observed at", false, 120, pickerType: "datetime-local"),
                Field("timezone", "Application time zone", false, 80, visible: false),
                Field("requested_response", "Required response", true, 2000),
                Field("callback", "Callback / NOC contact", false, 250),
            ],
            "URGENT AFTER-HOURS ONPAGE — {{severity}} — {{site}} — {{system}}",
            "URGENT AFTER-HOURS ONPAGE — ACKNOWLEDGEMENT REQUIRED\n\nSeverity / priority: {{severity}}\nSite: {{site}}\nNode / system: {{system}}\nIncident / alert: {{incident}}\nObserved at: {{observed_at}} {{timezone}}\nOperational impact: {{impact}}\nRequired response: {{requested_response}}\nCallback / NOC contact: {{callback}}\n\nPlease acknowledge this page and contact the NOC immediately.",
            routing: OperationalEmailRouting.ToOnly),

        Template("morning_report", "Morning Report",
            "Send the latest Global Dashboard shift analysis with optional attachments.",
            true, true, true,
            [
                Field("report_date", "Legacy report date", false, 80, visible: false),
                Field("reporting_window", "Legacy reporting window", false, 120, visible: false),
                Field("title", "Legacy report title", false, 250, visible: false),
                Field("summary", "Legacy summary", false, 200000, visible: false),
                Field("shift_analysis", "Latest shift analysis", false, 200000, visible: false),
            ],
            "Morning Operations Report",
            "{{shift_analysis}}",
            routing: OperationalEmailRouting.Manual,
            liveSource: "global_shift_analysis"),

        Template("fiber_incident_update", "Fiber Incident Update",
            "Send a reviewed fiber incident update through the shared Operational Email sender and history.",
            false, false, false,
            [
                Field("incident_id", "Incident ID", true, 32),
                Field("a_location", "A location", true, 255),
                Field("z_location", "Z location", true, 255),
                Field("incident_status", "Incident status", true, 64),
                Field("circuit_details", "Company-scoped circuit details", false, 100000, multiline: true),
            ],
            "FIBER INCIDENT UPDATE — {{incident_id}}",
            "FIBER INCIDENT UPDATE\n\nIncident: {{incident_id}}\nA/Z locations: {{a_location}} → {{z_location}}\nStatus: {{incident_status}}\nAffected circuits:\n{{circuit_details}}",
            routing: OperationalEmailRouting.Manual),

    ];

    private static OperationalEmailTemplateDefinition Template(
        string key,
        string label,
        string description,
        bool allowsBcc,
        bool allowsCc,
        bool allowsAttachments,
        IReadOnlyList<OperationalEmailTemplateField> fields,
        string defaultSubject,
        string defaultBody,
        IReadOnlyList<string>? sourceTemplateKeys = null,
        OperationalEmailRouting routing = OperationalEmailRouting.Manual,
        bool circuitScopedBcc = false,
        bool networkOrderAutofill = false,
        string? liveSource = null,
        IReadOnlyList<string>? linkedEditableFields = null) =>
        new(key, label, description, allowsBcc, allowsCc, allowsAttachments, fields,
            defaultSubject, defaultBody, sourceTemplateKeys ?? [], routing, circuitScopedBcc,
            networkOrderAutofill, liveSource, linkedEditableFields ?? []);

    private static OperationalEmailTemplateField Field(
        string key,
        string label,
        bool required,
        int maxLength,
        IReadOnlyList<string>? options = null,
        bool? multiline = null,
        bool? visible = null,
        string? inputType = null,
        string? pickerType = null) =>
        new(key, label, required, maxLength, options, multiline, visible, inputType, pickerType);
}
