import { ACCOUNT_PATH, PAGE_PERMISSION_MAP } from "./routeConfig";
import { PAGE_TABS, visibleTabs } from "./pageTabs";
import { hasActionPermission, hasPagePermission } from "./permissions";
import type { User } from "./AuthContext";

export interface HelpTopic {
  id: string;
  title: string;
  whatItDoes: string;
  whatItDoesNot: string;
  /** Page tab or section id. Topics stay hidden when the user cannot open that part. */
  tabId?: string;
  /** Show the topic when the user can open any listed tab or section. */
  tabIds?: readonly string[];
  /** Every listed permission is required. */
  requires?: readonly string[];
  /** At least one listed permission is required. */
  requiresAny?: readonly string[];
}

export interface PageHelpDefinition {
  title: string;
  whatItDoes: string;
  whatItDoesNot: string;
  topics: readonly HelpTopic[];
}

export interface ResolvedPageHelp extends PageHelpDefinition {
  topics: HelpTopic[];
}

type HelpAccess = Pick<HelpTopic, "tabId" | "tabIds" | "requires" | "requiresAny">;

const topic = (
  id: string,
  title: string,
  whatItDoes: string,
  whatItDoesNot: string,
  access: HelpAccess = {},
): HelpTopic => ({ id, title, whatItDoes, whatItDoesNot, ...access });

const page = (
  title: string,
  whatItDoes: string,
  whatItDoesNot: string,
  topics: readonly HelpTopic[],
): PageHelpDefinition => ({ title, whatItDoes, whatItDoesNot, topics });

/** Plain-language help for each screen. Tab and action topics use the same permission IDs as the workspace. */
export const PAGE_HELP: Readonly<Record<string, PageHelpDefinition>> = {
  "/": page(
    "Global Dashboards",
    "Review operational activity, risk, infrastructure health, and saved briefings.",
    "A score or outside report is not proof of an incident. Check the source evidence before acting.",
    [
      topic("operational", "Operational", "Shows recent threats, hazards, cloud incidents, and the current shift brief.", "It does not replace the source systems or confirm that every monitored source is current.", { tabId: "operational" }),
      topic("global", "Global risk", "Summarizes external cyber and physical risk, source coverage, evidence, and recent trends.", "It does not assess your internal assets or prove that a threat affects your network.", { tabId: "global" }),
      topic("internal", "Internal risk", "Shows the latest assessment of known internal assets and related threat evidence.", "An outside threat without a relevant asset match does not mean your systems are exposed.", { tabId: "internal" }),
      topic("brief", "Unified brief", "Combines cyber, physical, cloud, weather, crime, and internal-asset information in one briefing.", "It does not include every scoring detail or guarantee that the source data is complete.", { tabId: "brief" }),
      topic("infrastructure", "Infrastructure", "Shows imported service-availability trends, planned changes, and stability information.", "It does not replace live monitoring or update the source reports.", { tabId: "infrastructure" }),
      topic("generate", "Generate a brief", "Creates or refreshes an available dashboard brief from the current data.", "It does not send the brief to anyone. Sending requires separate access.", { tabIds: ["operational", "global", "internal", "brief", "infrastructure"], requires: ["reports.generate"] }),
      topic("broadcast", "Send a brief", "Sends an available brief through the configured sender.", "It does not create a new brief or change who can read the dashboard.", { tabId: "brief", requires: ["reports.dispatch"] }),
      topic("audit", "Audit the internal stack", "Compares internal assets with recent CISA Known Exploited Vulnerabilities.", "It does not prove that a vulnerability is present or exploitable on a specific device.", {
        tabId: "operational",
        requires: ["aiops.rca.run", "page.aiops-rca", "tab.aiops-rca.correlation"],
      }),
      topic("risk-snapshot", "Recalculate internal risk", "Runs a new risk calculation against the current internal asset records.", "It does not add missing asset data or generate the written brief.", { tabId: "internal", requires: ["risk.snapshot.generate"] }),
      topic("infrastructure-import", "Update infrastructure data", "Imports the allowed stability report and change-calendar data.", "It does not query the source monitoring system live.", { tabId: "infrastructure", requires: ["reports.infrastructure.import"] }),
    ],
  ),
  "/threat-telemetry": page(
    "Threat Telemetry",
    "Review threat articles, known exploited vulnerabilities, cloud notices, and local crime reports.",
    "These feeds support awareness. They do not confirm a security incident or replace your own investigation.",
    [
      topic("rss", "RSS triage", "Searches and filters articles from configured feeds. Select an article to review its score and evidence.", "A score is a sorting aid, not a stand-alone decision or confirmation of a threat.", { tabId: "rss" }),
      topic("kev", "CISA KEV", "Shows vulnerabilities that CISA lists as known to be exploited, with due dates and details.", "The list does not show whether a vulnerability affects your equipment.", { tabId: "kev" }),
      topic("cloud", "Cloud services", "Shows public provider incidents and maintenance notices, including notices limited to U.S. locations.", "It does not show tenant-specific service health or confirm that a provider is operating normally.", { tabId: "cloud" }),
      topic("crime", "Perimeter crime", "Maps recent Little Rock police reports near the configured headquarters point.", "Locations may be approximate. Distance is measured from headquarters, not from each facility.", { tabId: "crime" }),
      topic("sync", "Refresh threat feeds", "Requests a new data sync for the current feed or catalog.", "It does not change the source feed or guarantee that the source has new data.", { tabIds: ["rss", "kev", "cloud", "crime"], requires: ["data.sync"] }),
      topic("pin", "Pin an article", "Keeps an article in the pinned list for follow-up.", "Pinning does not change the article's source or confirm its claims.", { tabId: "rss", requires: ["threat.articles.pin"] }),
      topic("boost", "Adjust an article score", "Raises an article's score by the displayed amount for local triage.", "It does not change the underlying evidence or other users' source feeds.", { tabId: "rss", requires: ["threat.articles.boost"] }),
      topic("bluf", "Generate an article summary", "Asks the configured AI service to write a short article summary.", "The summary can be incomplete or wrong. Review the article and its sources.", { tabId: "rss", requires: ["ai.functions.trigger"] }),
    ],
  ),
  "/regional-grid": page(
    "Regional Grid",
    "Shows weather, fire, earthquake, and other hazard information near sites you can access.",
    "Maps and forecasts describe source data and geographic matches. They are not predictions of damage at a specific facility.",
    [
      topic("geospatial", "Geospatial overlay", "Shows selected hazard layers on a map and lists monitored sites that intersect them.", "A map match is not a site inspection or a measured impact.", { tabId: "geospatial" }),
      topic("executive", "Executive dashboard", "Summarizes current exposure and the selected date's weather outlook for allowed sites.", "Forecast text and probabilities are not facility-specific impact estimates.", { tabId: "executive" }),
      topic("hazard", "Hazard analytics", "Searches and compares current site-and-hazard matches, with separate forecast and outlook data.", "Table filters do not change the access scope used for current hazard data.", { tabId: "hazard" }),
      topic("matrix", "Location matrix", "Compares monitored locations with the available regional information.", "It does not add a buffer around sites or estimate damage.", { tabId: "matrix" }),
      topic("alerts", "Weather alerts log", "Lists current National Weather Service alerts. Select an alert to read its details and instructions.", "An alert's expected event end does not clear it before the source expires or cancels it.", { tabId: "alerts" }),
      topic("atmos", "Atmos weather", "Shows saved alert types, matching active alerts, a selected site's forecast, outlooks, and radar.", "A watch list changes your view; it does not change alert delivery or the source forecast.", { tabId: "atmos" }),
      topic("sync", "Sync hazard data", "Requests a fresh hazard-data sync from the configured sources.", "It does not control how often the background worker checks those sources.", { tabIds: ["geospatial", "executive", "hazard"], requires: ["data.sync"] }),
      topic("generate", "Generate a weather brief", "Creates a briefing for the selected date and site types.", "It does not include sites or data outside your access, and it does not send the brief.", { tabIds: ["executive", "hazard"], requires: ["reports.generate"] }),
      topic("email", "Email the selected outlook", "Sends the selected day's outlook through the configured email service.", "It does not change the selected date or include temperature ranges in the selected-day email.", { tabIds: ["executive", "hazard"], requires: ["email.send"] }),
    ],
  ),
  "/aiops-rca": page(
    "AIOps RCA",
    "Reviews infrastructure alerts, groups related events, and supports response work.",
    "An acknowledgement is not a resolution. Root-cause analysis is an aid, not proof of cause.",
    [
      topic("board", "Active board", "Shows current site health, alerts, event history, and response status.", "Marking an alert as seen does not clear an unresolved alert.", { tabId: "board" }),
      topic("patterns", "Predictive analytics", "Runs a historical analysis to find repeated service degradation.", "It does not predict an outage with certainty or change a site's status.", { tabId: "patterns" }),
      topic("global", "Global correlation", "Shows the tool for creating a report that combines AIOps events across the site types you can access.", "It does not include site types outside your access or replace the source alerts.", { tabId: "global" }),
      topic("analysis", "Run root-cause analysis", "Analyzes related alerts and available site context to suggest possible causes.", "The result is not a confirmed cause. Check the alert details and source systems.", { tabIds: ["board", "patterns"], requires: ["aiops.rca.run"] }),
      topic("acknowledge", "Acknowledge or resolve alerts", "Marks an alert as reviewed or resolves it when the action says it will.", "Acknowledging alone does not mark a site as healthy.", { tabId: "board", requires: ["aiops.alerts.acknowledge"] }),
      topic("dispatch", "Dispatch a ticket", "Sends the reviewed ticket to the configured destination and records the dispatch.", "It does not prove that the issue is fixed.", { tabId: "board", requires: ["aiops.tickets.dispatch"] }),
      topic("maintenance", "Set maintenance", "Records a maintenance window and its expected end time for a site.", "Maintenance does not hide active alert colors or stop alert escalation.", { tabId: "board", requires: ["aiops.maintenance.manage"] }),
      topic("generate", "Generate a situation report", "Creates a written summary from the available AIOps data.", "The report does not include sites you cannot access.", { tabId: "global", requires: ["reports.generate"] }),
    ],
  ),
  "/fiber-incidents": page(
    "Fiber Incident Console",
    "Records fiber outages and coordinates affected routes, crews, updates, and restoration.",
    "A route marked pending is not inferred from nearby cables. Check source data and confirm the route.",
    [
      topic("active", "Active incidents", "Shows open incidents, affected spans, crews, and the network map.", "The map does not show splice and handhole points; those appear in the route picker.", { tabId: "active" }),
      topic("history", "Incident history", "Lists closed incidents and their saved details and reports.", "Closing an incident does not depend on AI report generation succeeding.", { tabId: "history" }),
      topic("companies", "Companies and crew types", "Shows the reusable company and crew-type names used for incident staffing.", "Changing these names needs Manage Fiber Incidents access. Crew lead contacts are recorded on each incident.", { tabId: "companies" }),
      topic("manage-companies", "Change companies and crew types", "Adds, renames, or removes company and crew-type names.", "It does not change contacts already saved on an incident.", { tabId: "companies", requires: ["fiber.incidents.manage"] }),
      topic("create", "Create an incident", "Starts a guided form for the start time, route, contacts, circuits, and initial crews.", "It does not guess the route when the network source is unavailable.", { tabId: "active", requires: ["fiber.incidents.create"] }),
      topic("manage", "Manage an incident", "Adds or updates crews, circuits, milestones, notes, and restoration details.", "It does not allow changes after a crew group is released or an incident is closed.", { tabId: "active", requires: ["fiber.incidents.manage"] }),
      topic("communications", "Send an incident update", "Prepares company-specific messages, lets you review recipients, then sends the update.", "It does not send one company's circuit details to another company's recipients.", { tabId: "active", requires: ["fiber.incidents.communications.send"] }),
      topic("close", "Close an incident", "Records the close-out after spans are restored or after you confirm unresolved work.", "A slow or failed AI brief does not undo the close-out.", { tabId: "active", requires: ["fiber.incidents.close"] }),
      topic("brief", "Generate an incident brief", "Creates or refreshes an AI summary for the incident.", "The brief is not required to close an incident and may need review.", { tabIds: ["active", "history"], requires: ["reports.generate"] }),
    ],
  ),
  "/shift-logbook": page(
    "Shift Logbook",
    "Records shift updates and keeps searchable history for handoffs.",
    "A log entry records what a user entered. It does not verify the event against another system.",
    [
      topic("active", "Active shift", "Shows today's entries and the tools you can use to add notes and prepare a handoff.", "A generated handoff does not replace an operator's review.", { tabId: "active" }),
      topic("history", "History", "Searches entries by date and exports the rows currently shown.", "The export does not include entries hidden by the current search or date range.", { tabId: "history" }),
      topic("submit", "Add a log entry", "Adds a note under your account and selected role or shift.", "It does not change a user's assigned roles.", { tabId: "active", requires: ["logbook.entries.submit"] }),
      topic("all-roles", "View all roles", "Allows access to entries and summaries across roles, where the related controls are available.", "It does not grant access to other pages or change another user's role.", { requires: ["logbook.roles.all"] }),
      topic("draft", "Draft from AIOps", "Adds a draft line for each active correlated outage in the allowed AIOps data.", "It does not submit the entry until you choose to add it.", {
        tabId: "active",
        requires: ["aiops.rca.run", "page.aiops-rca"],
        requiresAny: ["tab.aiops-rca.board", "tab.aiops-rca.predictive"],
      }),
      topic("handoff", "Generate a handoff report", "Summarizes the selected shift or date range and adds the result as a log entry.", "AI-generated text can miss details. Review it before sharing.", { tabId: "active", requires: ["reports.generate"] }),
    ],
  ),
  "/reporting": page(
    "Reporting and Briefings",
    "Creates, reads, and shares daily or custom reports.",
    "Generated reports may omit or misstate source information. Review them before sending.",
    [
      topic("daily", "Daily Fusion", "Shows archived daily reports and the report tools your permissions allow.", "It does not change the source articles or guarantee that every source is current.", { tabId: "daily" }),
      topic("builder", "Report builder", "Finds article sources and lets you select material and set an objective for a report.", "It does not add articles you did not select or send the report automatically.", { tabId: "builder" }),
      topic("library", "Shared library", "Searches and opens reports saved for shared use.", "Deleting a saved report does not delete its source data.", { tabId: "library" }),
      topic("generate", "Generate a report", "Creates a report or briefing from the selected sources and settings.", "It does not send the report or save it to the shared library.", { tabIds: ["daily", "builder"], requires: ["reports.generate"] }),
      topic("dispatch", "Send a report", "Emails or broadcasts an available report through the configured sender.", "It does not change the saved report.", { tabIds: ["daily", "builder"], requires: ["reports.dispatch"] }),
      topic("library-save", "Save a report to the library", "Saves a report from the builder so users with library access can open it.", "It does not grant access to the Shared library tab.", { tabId: "builder", requires: ["reports.library.manage"] }),
      topic("library-delete", "Delete a library report", "Removes a report from the shared library.", "Deleting the saved report does not delete its source data.", { tabId: "library", requires: ["reports.library.manage"] }),
    ],
  ),
  "/operational-email": page(
    "Operational Email",
    "Lets you draft operational emails and review scheduled messages and delivery history. Sending or scheduling needs separate permissions.",
    "A draft is not sent until you send it or its schedule runs. Review recipients and message content first.",
    [
      topic("compose", "Compose", "Builds an email from a template and the operational details you enter.", "Choosing a template does not send the message.", { tabId: "compose" }),
      topic("scheduled", "Scheduled", "Shows future messages and lets authorized users cancel them.", "A scheduled message keeps its saved content and does not refresh, except for Morning Report.", { tabId: "scheduled" }),
      topic("history", "History", "Shows delivery results and the saved message details, including hidden recipients.", "A history entry cannot be resent by editing the original delivery.", { tabId: "history" }),
      topic("templates", "Template defaults", "Edits shared wording and recipient defaults used for new drafts.", "A change does not rewrite messages already sent or scheduled.", { tabId: "templates" }),
      topic("signatures", "Signatures", "Manages reusable signatures offered in the composer.", "A signature change does not update messages that already exist.", { tabId: "signatures" }),
      topic("send", "Send operational email", "Sends the reviewed message through the configured SMTP relay.", "It does not guarantee delivery to a recipient's inbox.", { tabId: "compose", requires: ["email.operational.send"] }),
      topic("schedule", "Schedule or cancel email", "Schedules a message or cancels an active schedule.", "It does not change the message's saved content.", { tabIds: ["compose", "scheduled"], requires: ["email.operational.schedule"] }),
      topic("template-manage", "Manage templates and signatures", "Changes shared defaults that other senders may use.", "It does not grant permission to send or schedule email.", { tabIds: ["templates", "signatures"], requires: ["email.templates.manage"] }),
    ],
  ),
  "/resources": page(
    "Resource Allocation",
    "Tracks equipment and field technicians assigned to fiber sites.",
    "A record or assignment does not confirm that a person or item is physically at the listed location.",
    [
      topic("board", "Allocation board", "Shows fiber-site status, the map, roster, and active assignments.", "Site status and AIOps alert status are separate and do not change each other.", { tabId: "board" }),
      topic("brief", "Readiness brief", "Summarizes equipment, technician, and site readiness using the board's scoring rules.", "Recommendations are not dispatch orders. Review the records before acting.", { tabId: "brief" }),
      topic("equipment", "Equipment", "Lists equipment, status, type, and location.", "It does not list equipment assigned to non-fiber monitored sites.", { tabId: "equipment" }),
      topic("personnel", "Personnel", "Lists field technicians, contact details, status, and location.", "Technician records are not user accounts.", { tabId: "personnel" }),
      topic("allocate", "Allocate resources", "Assigns equipment or technicians and updates their operational status.", "It does not create equipment or technician records.", { tabId: "board", requiresAny: ["resources.allocate", "resources.manage"] }),
      topic("manage", "Manage equipment and technicians", "Adds, edits, or removes resource records.", "Removing a technician returns their equipment to the home base; review the confirmation.", { tabIds: ["equipment", "personnel"], requires: ["resources.manage"] }),
      topic("generate", "Generate the readiness brief", "Creates a new AI summary from current resource records.", "The recommendations do not move equipment or staff.", { tabId: "brief", requires: ["reports.generate"] }),
    ],
  ),
  "/keyword-analysis": page(
    "Keyword Analysis",
    "Explains stored article scores, keyword matches, and category patterns.",
    "The charts describe stored data. They do not change an article's priority or prove a threat.",
    [
      topic("overview", "Overview", "Shows keyword coverage, score distribution, leading categories, and common matches.", "The date range does not change the full stored corpus used by some other tabs.", { tabId: "overview" }),
      topic("keywords", "Keywords", "Shows each keyword's weight, matches, and contribution. Select one to view its recent articles.", "A keyword weight is one part of a score, not a stand-alone priority.", { tabId: "keywords" }),
      topic("categories", "Categories", "Ranks article categories and shows details for the selected category.", "A category count does not measure severity.", { tabId: "categories" }),
      topic("timeline", "Timeline", "Charts article volume, match rate, and average score over time.", "A trend does not explain why a source changed.", { tabId: "timeline" }),
      topic("matrix", "Cross-reference", "Shows how often stored keywords appear in each category.", "It does not recategorize articles.", { tabId: "matrix" }),
      topic("recategorize", "Reclassify stored articles", "Re-runs the category rules on stored articles in batches.", "It does not change keyword weights or add new articles.", { tabId: "categories", requires: ["ai.functions.trigger"] }),
    ],
  ),
  "/admin": page(
    "Administration",
    "Shows the settings and reference data your access allows you to view or manage.",
    "Seeing a section does not grant permission to change its data. Each action needs its own permission.",
    [
      topic("facilities", "Facilities and sites", "Shows monitored locations and their map details.", "Changing locations needs separate access. Removing a site can affect resource assignments and contact records.", { tabId: "facilities" }),
      topic("resources", "Resource Allocation settings", "Sets the resource home base, equipment types, and related import data.", "These settings do not replace the records on the Resource Allocation page.", { tabId: "resources" }),
      topic("email-contacts", "Email contacts", "Shows Fiber company contacts and ONPAGE department addresses.", "Changing these contacts needs separate access. Names and phone numbers are not added to message text.", { tabId: "email-contacts" }),
      topic("network-orders", "Network orders and circuits", "Shows circuit IDs, endpoint locations, companies, and direct associations.", "Changing these records needs separate access. Associations are not followed through circuits added automatically.", { tabId: "network-orders" }),
      topic("assets", "Internal assets", "Shows the hardware and software inventory used for internal risk analysis.", "Changing this inventory needs separate access. Replacing it can remove records, so export a copy first.", { tabId: "assets" }),
      topic("rss", "RSS sources", "Shows article feeds, reliability levels, and keyword weights.", "Changing these records needs separate access. A feed's reliability does not prove that an article is true.", { tabId: "rss" }),
      topic("ai-smtp", "AI and integrations", "Shows AI provider, email relay, and connection settings.", "Changing these settings needs separate access. A successful connection test does not guarantee every later request will work.", { tabId: "ai-smtp" }),
      topic("auth", "Authentication", "Shows Microsoft sign-in and authentication settings.", "Changing these settings needs separate access. They do not change a user's permissions.", { tabId: "auth" }),
      topic("application", "Application settings", "Shows shared defaults, branding, notification destinations, scoring, and schedules.", "Changing a setting needs its own permission.", { tabId: "application" }),
      topic("arcgis", "ArcGIS integration", "Shows the connection and field mapping used by the Fiber Gateway.", "The API does not query the ArcGIS SQL Server directly or write to that source.", { tabId: "arcgis" }),
      topic("manage-arcgis", "Change the ArcGIS connection", "Updates the SQL Server connection and field mapping used by the Fiber Gateway.", "Testing the connection does not write to the source database.", { tabId: "arcgis", requires: ["settings.application.manage"] }),
      topic("users", "Users and roles", "Shows accounts and role details you are allowed to review.", "Changing accounts or role grants needs separate permissions. A role name alone does not grant access.", { tabId: "users" }),
      topic("audit-log", "Audit log", "Reviews retained access and change events.", "The log does not include events that were not recorded or data outside the retention period.", { tabId: "audit-log" }),
      topic("backup", "Backup and restore", "Explains backup and restore options. Creating or restoring backups needs a separate permission.", "Creating or restoring a backup needs separate permission. Legacy JSON and database imports are not full backups.", { tabId: "backup" }),
      topic("danger", "Danger zone", "Shows high-impact data cleanup and maintenance tools.", "Running an action needs separate access and may permanently delete data. Read each confirmation first.", { tabId: "danger" }),
      topic("manage-users", "Manage accounts", "Creates and updates individual or display accounts.", "Account management does not automatically grant the user every page permission.", { tabId: "users", requires: ["identity.users.manage"] }),
      topic("manage-roles", "Manage roles", "Creates roles and changes their permission grants.", "You can delegate only permissions and site types that you hold.", { tabId: "users", requires: ["identity.roles.manage"] }),
      topic("review-password-reset", "Review password-reset requests", "Approves or denies password-reset requests.", "A reset link is sent only after approval and only to an approved recovery address.", { tabId: "users", requires: ["identity.recovery.review"] }),
      topic("review-recovery-email", "Review recovery-email requests", "Approves or denies requests to add or change a recovery email address.", "The address is not active until the user verifies it.", { tabId: "users", requires: ["identity.recovery-email.approve"] }),
      topic("manage-facilities", "Change facilities and sites", "Imports, adds, or edits monitored locations and site contacts.", "Removing a site can affect resource assignments and contact records.", { tabId: "facilities", requires: ["settings.facilities.manage"] }),
      topic("manage-email-contacts", "Change email contacts", "Adds, edits, imports, or replaces Fiber and ONPAGE contact records.", "A replacement removes directory entries that are not in the imported file.", { tabId: "email-contacts", requires: ["settings.email-contacts.manage"] }),
      topic("manage-network-orders", "Change network orders and circuits", "Adds, edits, imports, or replaces circuit and association records.", "Imported associations link only to the records listed; they do not follow links automatically.", { tabId: "network-orders", requires: ["settings.network-orders.manage"] }),
      topic("manage-assets", "Replace internal asset inventories", "Imports a hardware or software inventory for internal risk analysis.", "Importing replaces that inventory. Export a copy first if you need to keep the current records.", { tabId: "assets", requires: ["settings.assets.manage"] }),
      topic("manage-rss", "Change feeds and keyword weights", "Adds, edits, imports, or removes RSS feeds and keyword weights.", "A weight changes one part of article scoring; it does not change the source article.", { tabId: "rss", requires: ["settings.rss.manage"] }),
      topic("manage-integrations", "Change AI and email settings", "Updates the AI provider, SMTP relay, and related connection settings.", "A connection test does not guarantee every later request will work.", { tabId: "ai-smtp", requires: ["settings.ai-smtp.manage"] }),
      topic("manage-auth", "Change Microsoft sign-in settings", "Updates the Microsoft sign-in configuration.", "It does not create accounts or change their permissions.", { tabId: "auth", requires: ["settings.auth.manage"] }),
      topic("app-config", "Change application settings", "Saves shared application defaults and integration settings.", "This does not include separate risk-scoring or scheduler permissions.", { tabId: "application", requires: ["settings.application.manage"] }),
      topic("risk-config", "Change risk scoring", "Updates the configured risk-scoring modes and overrides.", "It does not recalculate existing risk until a calculation runs.", { tabId: "application", requires: ["risk.scoring.manage"] }),
      topic("schedule-config", "Change scheduled jobs", "Updates validated worker schedules and their enabled state.", "It does not run a job immediately.", { tabId: "application", requires: ["settings.scheduler.manage"] }),
      topic("backup-manage", "Create or restore backups", "Creates, stages, or restores a protected backup.", "Restore pauses writes and creates a safety backup before installing the staged data.", { tabId: "backup", requires: ["backup.manage"] }),
      topic("danger-manage", "Run danger-zone actions", "Deletes selected records or runs an approved data-maintenance action.", "These actions cannot always be undone. Confirm the selected target first.", { tabId: "danger", requires: ["danger-zone.execute"] }),
      topic("clear-aiops", "Clear AIOps data", "Removes the selected AIOps alert or timeline data.", "It does not change other application data.", { tabId: "danger", requires: ["aiops.data.clear"] }),
    ],
  ),
  "/account": page(
    "Account settings",
    "Updates your profile, password, recovery email, theme, and clock format.",
    "These settings do not change your assigned roles or page permissions.",
    [
      topic("profile", "Profile", "Updates the name, job title, contact information, and default shift shown with your entries.", "It does not change your username or assigned roles.", { tabId: "profile" }),
      topic("password", "Password", "Changes your password after you confirm the current password.", "It does not change your recovery email.", { tabId: "password" }),
      topic("recovery", "Recovery email", "Requests a recovery-email change or resends its verification link.", "A new address is not active until it is approved and verified.", { tabId: "recovery" }),
      topic("appearance", "Appearance", "Changes your saved color theme and the clock's 12- or 24-hour format.", "It does not change risk colors or other users' preferences.", { tabId: "appearance" }),
    ],
  ),
  "/login": page(
    "Sign in",
    "Signs in to the workspace with your assigned NOC account or an enabled Microsoft sign-in option.",
    "Sign-in does not add pages or permissions to your account.",
    [
      topic("credentials", "Account details", "Use the username and password issued for your account.", "Microsoft email alone does not create or select a NOC account."),
      topic("access", "Your access", "After sign-in, the workspace opens a page your account can access.", "If a page is missing, ask an administrator to review your permissions."),
    ],
  ),
  "/forgot-password": page(
    "Reset a forgotten password",
    "Sends a password-reset request for review by a permitted user administrator.",
    "The request does not send a reset link right away or reveal whether an account exists.",
    [
      topic("request", "Request a reset", "Enter your username or approved recovery email and submit the request.", "A reset link is sent only after approval and only to an approved recovery address."),
      topic("display", "Accounts without recovery email", "A user administrator can help recover display accounts and accounts without a verified address.", "You cannot set a new password from this screen."),
    ],
  ),
  "/register": page(
    "Set up an account",
    "Completes an administrator-issued invitation by setting a password and profile details.",
    "Registration is not open to the public. The invitation sets the account's initial role.",
    [
      topic("invitation", "Invitation details", "Shows the username, email, and role attached to the invitation.", "You cannot change the role from this screen."),
      topic("profile", "Password and profile", "Sets a password and the profile details used in the workspace.", "The profile does not change the permissions included in the invitation."),
    ],
  ),
  "/reset-password": page(
    "Choose a new password",
    "Uses an approved, single-use link to set a new password.",
    "The link expires after 60 minutes. A successful reset signs the account out on other devices.",
    [
      topic("new-password", "Set a password", "Enter a password of at least 12 characters and confirm it.", "This does not change your account roles or recovery email."),
      topic("expired-link", "Expired or used link", "Request a new link if this one is missing, expired, or already used.", "An old link cannot be reused."),
    ],
  ),
  "/verify-email": page(
    "Verify recovery email",
    "Confirms the recovery email address linked to the emailed verification link.",
    "Verification does not change your password or grant workspace access.",
    [
      topic("verify", "Confirm the address", "Opening a valid link verifies the pending recovery address.", "A missing, expired, or used link cannot verify an address."),
      topic("next", "Next step", "After verification, use the sign-in page to request a password reset if needed.", "A password reset still needs administrator approval."),
    ],
  ),
  "/sso/callback": page(
    "Microsoft sign-in",
    "Completes Microsoft sign-in or links Microsoft to an existing NOC account.",
    "Microsoft does not create a NOC account or manage its roles.",
    [
      topic("sign-in", "Complete sign-in", "Returns the one-time Microsoft sign-in result to the workspace.", "The one-time handoff cannot be reused."),
      topic("link", "Link an account", "Confirms the existing NOC username and password before linking Microsoft.", "A matching email address alone does not select or create a NOC account."),
    ],
  ),
  "/ui-kit": page(
    "UI kit",
    "Previews shared interface components for development.",
    "This screen is a component preview, not live operational data.",
    [
      topic("components", "Component examples", "Shows sample buttons, forms, alerts, tables, and dialogs.", "Actions here do not change real incidents or records."),
    ],
  ),
  "/application-error": page(
    "Application error",
    "Explains what to do when the workspace cannot load a screen.",
    "Reloading may not fix a repeated problem. Send the technical details to an administrator if it continues.",
    [
      topic("reload", "Reload the workspace", "Loads the latest application files and tries the screen again.", "Reloading does not save unfinished changes."),
      topic("support", "Send error details", "Copies the error message, page address, time, and browser details for support.", "The copied details do not include passwords or session tokens."),
    ],
  ),
};

const ACCESS_DENIED_HELP: PageHelpDefinition = page(
  "Access denied",
  "Your current access does not include this page. Ask an administrator to review the permissions assigned to your account.",
  "Opening help does not change your access or show details from a page you cannot open.",
  [],
);

const NOT_FOUND_HELP: PageHelpDefinition = page(
  "Page not found",
  "This address does not match an available workspace page. Use navigation or go back.",
  "This screen does not restore a moved page or change your account.",
  [],
);

/** Return only help topics the signed-in user can reach with their current page, tab, and action grants. */
export function resolvePageHelp(pathname: string, user: User | null, fallbackTitle?: string): ResolvedPageHelp {
  const requiredPage = PAGE_PERMISSION_MAP[pathname];
  if (requiredPage && !hasPagePermission(user, requiredPage)) {
    return { ...ACCESS_DENIED_HELP, title: fallbackTitle || ACCESS_DENIED_HELP.title, topics: [] };
  }

  const definition = PAGE_HELP[pathname] ?? NOT_FOUND_HELP;
  const pageTabs = PAGE_TABS[pathname];
  const allowedTabs = pageTabs ? new Set(visibleTabs(user, pageTabs).map(tab => tab.id)) : null;
  const topics = definition.topics.filter(item => {
    const requiredTabs = item.tabIds ?? (item.tabId ? [item.tabId] : []);
    return (!requiredTabs.length || !allowedTabs || requiredTabs.some(tabId => allowedTabs.has(tabId)))
    && (item.requires ?? []).every(permission => hasActionPermission(user, permission))
    && (!item.requiresAny?.length || item.requiresAny.some(permission => hasActionPermission(user, permission)));
  });

  const isProtected = Boolean(requiredPage) || pathname === ACCOUNT_PATH;
  return {
    ...definition,
    title: fallbackTitle || definition.title,
    whatItDoes: isProtected
      ? "Explains the page sections and actions available to your current permissions."
      : definition.whatItDoes,
    whatItDoesNot: isProtected
      ? "It does not show topics outside your access or grant extra access. The server checks each action when you use it."
      : definition.whatItDoesNot,
    topics,
  };
}
