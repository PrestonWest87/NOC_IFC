What this repo does: This is a NOC workspace that collects RSS, cloud, weather, crime, telemetry, and SolarWinds data, correlates it, and presents it to operators. It uses a React frontend, .NET API/Worker/Webhook, and one shared SQLite database; it also sends operational email and creates AI briefs.

Load assumed: A small NOC with about five analysts, one API, one Worker, one Webhook, continuous alerts, and routine service restarts on one Linux/Docker host. There is no payment workflow, but external LLM and mail services can incur usage costs.

## Must fix

1. **First-admin setup accepts a known password and can skip account creation** (`.env.example:6`; `src/NocIfc.Migrator/Program.cs:41-61`; `src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs:172-184`)
   - **What this is:** The example file gives a non-empty first-admin password. The migrator only requires a non-blank password when the database file does not exist.
   - **Problem:** Copying the example without editing it creates an `admin` account with a public password. If an empty database file already exists and the password is blank, migration succeeds but the seeder creates no admin.
   - **Fix:** Leave the example value blank and require a 12-character password whenever there are no users; reject the placeholder too.
   - **If we skip it:** A fresh system may have a known administrator credential or be healthy but impossible to sign in to.

2. **The API authentication check does not match route matching** (`src/NocIfc.Api/Middleware/SessionAuthenticationMiddleware.cs:29-35`; `src/NocIfc.Api/Controllers/SystemStatusController.cs:13-27`)
   - **What this is:** The middleware recognizes `/api/v1` with a case-sensitive prefix check. The system-status action has no separate authentication filter.
   - **Problem:** ASP.NET route matching accepts different letter case, so a path that does not match the middleware check can still reach this controller and return service, database, restore, and backup status.
   - **Fix:** Match the API prefix with the same case rules as routing and add an authenticated-session check to the status action. Test the full routed request, not only the middleware helper.
   - **If we skip it:** An unauthenticated caller who can reach the API can read internal service status.

3. **The SAP feed setting can make server-side requests to arbitrary hosts** (`src/NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs:190-210`; `src/NocIfc.Api/Controllers/ApplicationSettingsController.cs:75-103`; `src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs:79-82,192-209`)
   - **What this is:** A user with the Settings page, Application Settings tab, and `Manage Application Settings` action can set an HTTP(S) feed URL. The Worker and API fetch it, with no destination-address check.
   - **Problem:** A delegated settings user can make the server request addresses that the user's browser cannot reach. Redirects are also followed, and query-string tokens are allowed.
   - **Fix:** Restrict the feed to approved hosts and destinations, require HTTPS for token-bearing URLs, and disable or revalidate redirects.
   - **If we skip it:** A settings account can use the server as a doorway to internal services or expose a feed token over plaintext HTTP.

4. **Ordinary status text can resolve an active SolarWinds alert** (`src/NocIfc.Application/Features/AIOps/SolarWindsWebhookCommands.cs:11-28,38-59`; `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSolarWindsWebhookStore.cs:20-37`)
   - **What this is:** The normalizer treats broad words such as “up” as a recovery signal anywhere in status or description text.
   - **Problem:** A status like “interface up, protocol down” contains “up” and is marked resolved. The store then resolves active rows for that node and site.
   - **Fix:** Use an explicit SolarWinds recovery state/event field and resolve only the matching alert identity.
   - **If we skip it:** An unresolved outage can disappear from the operator board.

5. **Acknowledged webhook alerts can be lost before they reach SQLite** (`src/NocIfc.Webhook/Program.cs:72-80`; `src/NocIfc.Webhook/SolarWindsWebhookQueue.cs:8-37`; `src/NocIfc.Webhook/SolarWindsWebhookProcessor.cs:18-37`)
   - **What this is:** HTTP 200 means the body entered an in-memory queue, not that it was written to the database. The processor logs and drops a body when persistence fails.
   - **Problem:** Under the assumed continuous alert stream, a restart or SQLite write failure after the 200 response loses an event that SolarWinds may not resend.
   - **Fix:** Persist an inbox row before returning 200 and mark it complete only after alert persistence, or return a retryable failure until the write succeeds.
   - **If we skip it:** Monitoring gaps can be invisible to the sender and can miss escalation.

## Should fix

6. **Legacy webhook signatures do not authenticate their timestamp** (`src/NocIfc.Webhook/WebhookSignatureVerifier.cs:37-71,74-97`; `Documentation/WEBHOOK.md:13-17`; `qa/NocIfc.Api.Tests/WebhookGatewayTests.cs:18-52`)
   - **What this is:** The verifier accepts a compatibility signature over the body alone, even when a timestamp is present. Replay tracking exists only in memory and expires entries.
   - **Problem:** A captured legacy signature is not tied to freshness, so the documented compatibility path can accept it again after its replay entry expires.
   - **Fix:** Retire body-only signatures and require the timestamp-bound signature. Keep a test that rejects the old form.
   - **If we skip it:** A previously signed alert can be submitted again after the replay cache forgets it.

7. **The legacy SQLite upload buffers before checking its configured limit** (`src/NocIfc.Api/Controllers/BackupRestoreController.cs:81-107`; `compose.dev-c.yaml:16-19`; `web/nginx.conf:5`)
   - **What this is:** The admin-only `.db` import allows a 100-GiB request and binds it as `IFormFile`; the configured backup limit is checked only after form binding.
   - **Problem:** ASP.NET stages the upload under `/app/data` before that check, then the action copies it to a second temporary file on the same volume. The default accepted backup size is only 10 GiB.
   - **Fix:** Stream the file and enforce `BACKUP_MAX_BYTES` while reading, as the staged-backup endpoint does; remove the legacy route if it is no longer needed.
   - **If we skip it:** One oversized admin upload can fill the SQLite volume and stop writes and backups.

8. **Grouped email schedules are saved one company at a time** (`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailSendCommands.cs:151-169`; `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalEmailStore.cs:277-363`; `qa/NocIfc.Application.Tests/OperationalEmailSendCommandsTests.cs:257-283`)
   - **What this is:** A grouped Fiber schedule creates a separate schedule row for each company, and each row commits in its own transaction.
   - **Problem:** If the request is cancelled or a later insert fails after the first commit, earlier companies stay scheduled and can send even though the API returned an error. Retrying can duplicate those sends.
   - **Fix:** Insert all rows in one transaction and expose them to the Worker only after the group commits.
   - **If we skip it:** One composer action can turn into an incomplete or duplicated set of company notices.

9. **WebSocket session tokens are kept in request URLs and logs** (`web/src/hooks/useAIOpsWebSocket.ts:45-50`; `web/nginx.conf:76-82`; `Documentation/DEPLOYMENT.md:319`)
   - **What this is:** The browser sends the session token in the WebSocket query string, and the bundled Nginx logs `/ws` requests by default.
   - **Problem:** Proxy and container logs can retain a live bearer token. The deployment guide already calls out this risk.
   - **Fix:** Use a secure HttpOnly cookie where possible; otherwise redact query strings or disable access logging for `/ws` at every proxy.
   - **If we skip it:** A reader of retained logs may be able to use an unexpired session.

10. **The default Compose stack exposes plain HTTP ports on every host interface** (`compose.dev-c.yaml:51-68,80-99`; `web/nginx.conf:48-52,76-82`; `Documentation/DEPLOYMENT.md:327-328`)
   - **What this is:** The UI, API, and Webhook are published on all interfaces without TLS. The Nginx `allow 10.0.0.0/8` rule has no `deny all` and does not restrict other clients.
   - **Problem:** The quick start permits direct LAN use, so login and session traffic can cross an untrusted network in plaintext; the API and Webhook ports bypass the Nginx rule.
   - **Fix:** Bind local-development ports to loopback and require a firewall plus HTTPS reverse proxy for remote analyst access.
   - **If we skip it:** Anyone able to observe that network can read credentials and session traffic.

11. **Remote LLM credentials can be sent over plain HTTP** (`src/NocIfc.Infrastructure/Integrations/Llm/ProviderAwareLlmClient.cs:63-68,89-97,168-181`)
   - **What this is:** The client accepts public `http://` endpoints and attaches the API key as a Bearer credential.
   - **Problem:** If an administrator configures a remote model over HTTP, the key and NOC prompts travel without encryption.
   - **Fix:** Require HTTPS for remote endpoints; keep HTTP only for explicitly selected, trusted local providers.
   - **If we skip it:** A network observer can steal the provider key and read submitted operational data.

12. **Scheduled and manual sync work has no shared concurrency limit** (`src/NocIfc.Worker/SchedulerWorker.cs:21-27,201-239`; `src/NocIfc.Application/Features/Settings/SchedulerSettingsCommands.cs:85-93`; `src/NocIfc.Api/Controllers/ThreatController.cs:145-204`; `src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs:109-116`; `compose.dev-c.yaml:69-78`; `Documentation/DEPLOYMENT.md:265-280`)
   - **What this is:** The Worker prevents only the same job from overlapping inside that process. Its startup group starts three LLM briefs together, while API manual-sync routes call the same jobs outside that guard.
   - **Problem:** A manual RSS or cloud refresh can run beside its scheduled copy; startup also launches three large briefs together. Compose has no worker memory limit, despite the deployment guide saying one exists.
   - **Fix:** Cap concurrent heavy jobs and use one shared per-job lease for manual and scheduled syncs; add the stated memory limit or correct the guide.
   - **If we skip it:** Duplicate provider calls and concurrent SQLite writes can slow ingestion or exceed provider limits.

13. **API brief generation has no task cap or progress cleanup** (`src/NocIfc.Api/Services/DashboardBriefGenerationState.cs:14-38,41-75`; `src/NocIfc.Api/Controllers/DashboardController.cs:151-209`)
   - **What this is:** Every authorized generation request starts a new background task and stores its progress in a singleton dictionary.
   - **Problem:** Repeated requests create concurrent LLM work, and completed progress entries are never removed.
   - **Fix:** Limit concurrent generations and remove completed/failed entries after a short retention period.
   - **If we skip it:** Provider load and API memory grow with repeated clicks or automated requests.

14. **Adopted databases keep their old file permissions** (`src/NocIfc.Migrator/Program.cs:41-54`; `Documentation/GETTING_STARTED.md:33-39`; `Documentation/DEPLOYMENT.md:292-295`)
   - **What this is:** The migrator sets mode `0600` only for a newly created database; existing and adopted SQLite files keep their old mode.
   - **Problem:** A legacy file left readable by group/other accounts contains plaintext SMTP and LLM credentials as well as password hashes.
   - **Fix:** Set private permissions on the database and SQLite sidecars after every migration, and make the data directory private.
   - **If we skip it:** Other users on a shared host can read secrets directly from the database file.

15. **Operational email history has no storage bound** (`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailSendCommands.cs:74-76,1204-1262`; `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalEmailStore.cs:277-363,1009-1070`; `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteDangerZoneStore.cs:90-165`)
   - **What this is:** Message bodies, recipients, delivery snapshots, and attachment bytes are retained indefinitely. The source selector also groups all successful deliveries before applying its result limit.
   - **Problem:** One maximum-size 20-MiB attachment per day adds about 7 GiB of database data per year; source lookups also get slower as delivery history grows. The default backup limit is 10 GiB.
   - **Fix:** Define a retention or size policy for completed attachments/history, and filter source-group queries before aggregating old deliveries.
   - **If we skip it:** Long-running use can exhaust backup/storage limits and slow the email composer.

16. **Mimecast status is fetched from the Meraki feed** (`src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs:27-42`; `qa/NocIfc.Application.Tests/CloudStatusSyncClientTests.cs:12-16,45-62`)
   - **What this is:** The `Mimecast` provider uses the same URL as `Cisco Meraki`.
   - **Problem:** Meraki incidents can appear under Mimecast, and Mimecast incidents are never polled.
   - **Fix:** Use Mimecast's current status feed and assert each provider's URL in a test.
   - **If we skip it:** Cloud status reports are wrong for both providers.

## Nice to have

17. **The reverse-proxy example targets the wrong web port** (`Documentation/DEPLOYMENT.md:219-250`; `compose.dev-c.yaml:93-99`)
   - **What this is:** The proxy example points to host port 8501, while the active `dev` Compose file publishes the web service on 8503.
   - **Problem:** Following the example on this branch sends browser traffic to a port with no listener.
   - **Fix:** Change the example to 8503 or label it explicitly as the separate `dev-c` port.
   - **If we skip it:** A TLS proxy built from the guide returns errors until its upstream is corrected.

18. **The standalone frontend instructions omit the required Node version** (`web/package.json:6-14`; `web/package-lock.json:3991-4009`; `Documentation/DEPLOYMENT.md:182-188`)
   - **What this is:** Vite 8 requires Node 20.19+ or 22.12+, but the standalone `npm ci`/`npm run dev` instructions give no version and `package.json` has no `engines` field.
   - **Problem:** On Node 18.19.1, the documented build fails in Vite before bundling. The Docker Node 22 build succeeds.
   - **Fix:** Declare the supported Node range in `package.json` and the standalone setup guide.
   - **If we skip it:** Developers following the guide can install dependencies and then be unable to run the frontend.

19. **Remove the unused Deck.gl widgets package** (`web/package.json:15-20`; `web/package-lock.json:104-116,3439-46`; `Documentation/config/package_json.md:34-40`)
   - **What this is:** `@deck.gl/widgets` has no imports in the app, tests, or runtime config; it brings in Preact, which also has no other consumer.
   - **Problem:** It adds install and lockfile weight without supplying a feature.
   - **Fix:** Remove the direct dependency and regenerate the lockfile; Floating UI remains required by Headless UI.
   - **If we skip it:** Installs remain larger than needed.

Verdict: The core is well tested for a single-host deployment, but fix the bootstrap, route guard, server-side URL fetch, and webhook alert handling before treating it as production-safe.

Lean: -25 lines, -2 dependencies possible.

Not checked: Every low-risk CRUD controller, generated EF migration/entity, all React pages, and live production database/provider/browser behavior were not read or exercised end to end. The clean Docker .NET suite passed 440 tests; the Node 22 Docker frontend build passed, while host Node 18 failed because it is below the locked toolchain minimum. `npm audit` reports three high advisories, but runtime reachability was not established; a host NuGet advisory scan was unavailable because `dotnet` is not installed. I found 11 explicit `shortcut:`/`ponytail:` comments; the webhook queue limit is covered above because routine restarts cross it, and I did not list the other 10 without evidence their stated bounds are exceeded.
