# User Guide

This guide helps analysts, shift leads, and incident responders use the browser workspace. Your assigned roles determine which pages and actions you can use. If a page or action is missing, ask an administrator to review your access.

## Sign in and find your way

1. Sign in with your NOC account. If your organization enables Microsoft sign-in, you can use it after your account is linked.
2. Use the sidebar to open a workspace page. The pages and tabs you can open depend on your access.
3. Use **Page help** in the top bar to read about the current screen. Point to a control or move keyboard focus to it to see its tooltip.
4. Press **Ctrl+K** (**⌘K** on Mac) to search for a page, tab, or starred view.

An expired sign-in returns `401`; sign in again. A `403` means you are signed in but do not have access to that action. Contact an administrator rather than retrying it.

## Choose a task

| Task | Workspace page | More detail |
|---|---|---|
| Review the current operating picture and saved briefings | Global Dashboards | [Dashboard reference](../reference/WORKSPACE_BEHAVIOR.md#global-dashboards) |
| Review articles, vulnerabilities, cloud notices, and local crime reports | Threat Telemetry | [Threat Telemetry reference](../reference/WORKSPACE_BEHAVIOR.md#threat-telemetry) |
| Check weather and other regional hazards near monitored sites | Regional Grid | [Regional Grid reference](../reference/WORKSPACE_BEHAVIOR.md#regional-grid) |
| Investigate infrastructure alerts and record response actions | AIOps RCA | [AIOps RCA reference](../reference/WORKSPACE_BEHAVIOR.md#aiops-rca) |
| Coordinate a fiber outage, crews, updates, and restoration | Fiber Incident Console | [Fiber Incident reference](../reference/WORKSPACE_BEHAVIOR.md#fiber-incident-console) |
| Review field technicians, equipment, and readiness | Resource Allocation | [Resource Allocation reference](../reference/WORKSPACE_BEHAVIOR.md#resource-allocation) |
| Record a shift update or prepare a handoff | Shift Logbook | [Logbook reference](../reference/WORKSPACE_BEHAVIOR.md#shift-logbook) |
| Create, review, or share a report | Reporting & Briefings | [Reporting reference](../reference/WORKSPACE_BEHAVIOR.md#reporting-and-briefings) |
| Prepare or review an operational email | Operational Email | [Email reference](../reference/WORKSPACE_BEHAVIOR.md#operational-email) |
| Update your profile, password, recovery email, or display preferences | Account settings | [Account settings reference](../reference/WORKSPACE_BEHAVIOR.md#account-settings) |

## Review information before acting

- Check the source time, warning, or freshness status before treating a result as current.
- Read the underlying evidence before acting on a score, map match, forecast, or generated briefing.
- An acknowledgement records that an alert was reviewed; it does not resolve the alert.
- A forecast or map intersection is not proof of damage at a specific site.
- Review recipients and message content before sending or scheduling email.
- Record decisions and handoff details in the Shift Logbook.

Generated reports can be incomplete or wrong. Use them as summaries of supplied evidence, not as a replacement for source systems or operator review.

## When access or a feature is unavailable

Ask an administrator to check your page, tab, action, and site-type access. A visible control does not grant permission to use it; the server checks each protected request.

For service or data problems, see [Troubleshooting](../operations/TROUBLESHOOTING.md). For exact access rules, see [Permissions](../administration/PERMISSIONS.md).
