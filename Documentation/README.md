# NOC IFC Documentation

Use this index to find guidance for the active NOC Intelligence Fusion Center (IFC) workspace. The guides describe the current C# application and React web client.

Production and development use separate Compose projects, data directories, and ports. Follow the instructions for the environment you plan to change. The [GitHub Pages showcase](publishing/GITHUB_PAGES_SHOWCASE.md) is a static product overview, not the application or its API.

## Find guidance by role

| Your task | Start here |
|---|---|
| Start a development workspace | [Getting Started](guides/GETTING_STARTED.md) |
| Use the browser workspace | [User Guide](guides/USER_GUIDE.md), [Workspace Behavior Reference](reference/WORKSPACE_BEHAVIOR.md) |
| Manage accounts, permissions, and delegated access | [Administration](administration/README.md), [Permissions](administration/PERMISSIONS.md) |
| Deploy, back up, restore, or troubleshoot | [Operations](operations/README.md) |
| Understand system boundaries and data movement | [Architecture](architecture/README.md) |
| Integrate with HTTP, WebSocket, or SolarWinds webhook contracts | [API Reference](reference/API.md), [Webhook Guide](operations/WEBHOOK.md) |
| Maintain code and documentation | [Engineering](engineering/README.md) |
| Learn product and technical terms | [Glossary](reference/TERMS.md) |

## Documentation map

| Folder | Contents |
|---|---|
| [`guides/`](guides/README.md) | Development setup and task-oriented workspace guidance |
| [`administration/`](administration/README.md) | Access control and administrative responsibilities |
| [`operations/`](operations/README.md) | Deployment, backups, maintenance, and incident troubleshooting |
| [`architecture/`](architecture/README.md) | Runtime design, service boundaries, data flows, frontend, and model workflows |
| [`reference/`](reference/README.md) | API, database, migrations, scheduler, and detailed behavior contracts |
| [`engineering/`](engineering/README.md) | Source coverage, writing standard, audit record, and repository workflow |
| [`publishing/`](publishing/README.md) | Static showcase and its publication |
| [`config/`](config/) | Build, Compose, and environment-template references |
| [`src/`](src/README.md) | Source-mirrored C# references |
| [`web/`](web/README.md) | Source-mirrored React and TypeScript references |

## Which information is current?

Executable code and tracked configuration define current behavior. Update the relevant guide when an endpoint, permission, table, schedule, or user action changes.

`Documentation/src/` mirrors the eight C# projects in `src/`. Each handwritten source file has a matching page. Folder indexes document generated Entity Framework entities and migrations.

`Documentation/web/src/` mirrors the frontend. Route pages document their feature folders. Folder indexes document Administration, shared UI components, and dashboard widgets.

See the [Code Reference](engineering/CODE_REFERENCE.md) for coverage rules, the [Documentation Standard](engineering/DOCUMENTATION_STANDARD.md) for writing and review requirements, and the [Documentation Audit](engineering/DOCUMENTATION_AUDIT.md) for current checks and findings.

The [C# conversion record](../README_DEV_C.md) preserves dated conversion history. Other historical behavior is labeled in the relevant reference. Retired Python behavior is not part of the active runtime.
