# NOC Intelligence Fusion Center

The NOC Intelligence Fusion Center (IFC) is a workspace for Network Operations Center teams. It brings configured threat, infrastructure, regional hazard, physical-security, and asset information together so operators can review evidence, coordinate response, and record decisions.

[View the GitHub Pages showcase](https://prestonwest87.github.io/NOC_IFC/) · [Read the documentation](Documentation/README.md)

## What the IFC supports

- Review operational status, risk assessments, and shift briefings.
- Triage articles, vulnerabilities, cloud notices, weather, and regional events.
- Correlate infrastructure alerts and record investigation, dispatch, and maintenance actions.
- Coordinate fiber incidents, affected routes, crews, updates, and restoration.
- Track equipment and field technicians assigned to fiber sites.
- Keep shift records, create reports, and send operational email.
- Manage accounts, permissions, integrations, and application settings.

The system presents source evidence and calculated summaries. Operators must verify important findings against the relevant source system before acting. A missing feed, empty result, or unavailable integration is not proof that there is no event.

## Runtime at a glance

The active application uses a .NET 10 backend, a React and TypeScript web client, and a shared SQLite database. EF Core migrations define the database schema.

| Component | Responsibility |
|---|---|
| API | REST and WebSocket access, authentication, and server-side authorization |
| Worker | Scheduled collection, analysis, reporting, email, maintenance, and escalation |
| Webhook | Validates and queues SolarWinds alert requests |
| Fiber Gateway | Owns all connections to the ArcGIS fiber SQL Server |
| Migrator | Applies schema migrations, seeds defaults, and prepares database restores |
| Web client | Browser workspace served by Nginx or Vite during development |

SMTP, language-model providers, and external data feeds depend on local configuration and network access. The frontend is not an authorization boundary; the server checks protected requests.

## Documentation by task

| If you need to… | Start here |
|---|---|
| Start a development workspace | [Getting Started](Documentation/guides/GETTING_STARTED.md) |
| Use the browser workspace | [User Guide](Documentation/guides/USER_GUIDE.md) |
| Administer access and settings | [Administration](Documentation/administration/README.md) |
| Deploy, back up, or recover the system | [Operations](Documentation/operations/README.md) |
| Understand architecture and data flows | [Architecture](Documentation/architecture/README.md) |
| Integrate with HTTP or webhook contracts | [API reference](Documentation/reference/API.md), [Webhook guide](Documentation/operations/WEBHOOK.md) |
| Contribute or maintain documentation | [Engineering](Documentation/engineering/README.md) |

The [documentation index](Documentation/README.md) explains the full documentation tree. Source-mirrored pages under `Documentation/src/` and `Documentation/web/src/` describe individual backend and frontend files.

## Development checks

```bash
dotnet test NocIfc.sln
cd web && npm run build
node scripts/check-documentation.mjs
```

The development and production Compose stacks use separate project names, data directories, and ports. Follow the correct environment-specific instructions in [Getting Started](Documentation/guides/GETTING_STARTED.md) or [Deployment](Documentation/operations/DEPLOYMENT.md). Do not point a development stack at production data.
