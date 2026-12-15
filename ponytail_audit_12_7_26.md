What this repo does: NOC dashboard that ingests RSS, cloud, weather, crime, and SolarWinds data; stores it in SQLite; and serves operators through a React SPA and .NET API, Worker, and Webhook. It also generates AI briefs and operational email.

Load assumption: One Linux/Docker host, one API/Worker/Webhook set, one SQLite database, and a few analysts using it continuously. No payment processing; external LLM and mail services may still have usage costs.

## Must fix

1. **Reject the shipped bootstrap-password placeholder** — `.env.example:6`; `src/NocIfc.Migrator/Program.cs:41-54`; `src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs:172-183`
   - **What this is:** The example environment file supplies a non-empty initial administrator password, and the migrator only rejects a blank value.
   - **Problem:** Copying the template without replacing that value creates the first `admin` account with a predictable password. The docs warn operators, but the application still accepts the placeholder.
   - **Fix:** Leave the template value blank and make first-run setup fail until a real password is supplied; explicitly reject the placeholder too.
   - **If we skip it:** A reachable first-run installation may be taken over through the known bootstrap credential.

2. **Align authentication path checks with route matching** — `src/NocIfc.Api/Middleware/SessionAuthenticationMiddleware.cs:29-35`; `src/NocIfc.Api/Controllers/SystemStatusController.cs:13-27`
   - **What this is:** The middleware recognizes the API prefix with a case-sensitive string check. The system-status controller has no action-level authentication filter and relies on that middleware.
   - **Problem:** ASP.NET Core route matching is case-insensitive, while the middleware check is not. The status action has no independent sign-in check, so a route that reaches the action without satisfying the guard can still be served.
   - **Fix:** Use a case-insensitive, segment-aware API path check and require an authenticated session at the controller boundary. Add a route-casing regression test.
   - **If we skip it:** Unauthenticated callers who can reach the API may learn database, restore, backup, worker, and WebSocket status.

3. **Require precise recovery signals before closing alerts** — `src/NocIfc.Application/Features/AIOps/SolarWindsWebhookCommands.cs:11-28,38-59`; `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSolarWindsWebhookStore.cs:20-37`
   - **What this is:** Recovery is inferred from broad words in free text, and a missing/unknown site removes the site constraint from the database update.
   - **Problem:** Ordinary descriptions can contain a recovery word, and repeated node names at different sites can cause one event to resolve several unrelated alerts.
   - **Fix:** Prefer an explicit SolarWinds recovery status and target a stable incident/node/site identity; do not treat an unknown site as a wildcard.
   - **If we skip it:** Active outages can disappear from the board and be missed by operators.

## Should fix

4. **Bind webhook timestamps into every accepted signature** — `src/NocIfc.Webhook/WebhookSignatureVerifier.cs:15-17,37-71,74-97`; `qa/NocIfc.Api.Tests/WebhookGatewayTests.cs:18-52`
   - **What this is:** The verifier accepts a compatibility signature that covers the body but not the timestamp; replay tracking is held only in process memory.
   - **Problem:** Replay protection does not reliably survive a restart or multiple webhook instances when the accepted signature does not authenticate the timestamp.
   - **Fix:** Require timestamp-bound signatures. If compatibility is still needed, make it an explicit, temporary migration option; use shared replay state if the service is ever replicated.
   - **If we skip it:** A previously signed event may be accepted again in restart or multi-instance scenarios.

5. **Keep WebSocket session tokens out of request logs** — `web/src/hooks/useAIOpsWebSocket.ts:45-50`; `web/nginx.conf:76-82`; `Documentation/DEPLOYMENT.md:319`
   - **What this is:** The browser places the session bearer token in the WebSocket request URL, and the bundled Nginx access log includes `/ws` requests by default.
   - **Problem:** Proxy or container logs can retain a live session credential. The deployment guide already notes this risk.
   - **Fix:** Prefer a secure, HttpOnly cookie for WebSocket authentication, or suppress/redact query strings in every proxy and log collector handling `/ws`.
   - **If we skip it:** Anyone who can read retained access logs may be able to use an unexpired session.

6. **Stream and bound legacy database uploads before buffering** — `src/NocIfc.Api/Controllers/BackupRestoreController.cs:81-107`; `compose.dev-c.yaml:16-19`; `web/nginx.conf:5`
   - **What this is:** The admin-only `.db` import binds an `IFormFile` with a 100-GiB request allowance, then checks `BACKUP_MAX_BYTES` after form binding and copies the file again.
   - **Problem:** Form binding can stage the upload before the size check. Compose places ASP.NET and temporary files on the shared data volume, so an oversized upload can consume space needed by SQLite and backups.
   - **Fix:** Stream with `MultipartReader` and enforce the configured byte limit as data arrives, like the staged-backup endpoint; remove the legacy route if it is no longer needed.
   - **If we skip it:** A large admin upload can fill the database volume and interrupt writes, backups, and restores.

7. **Protect the default Compose ports with a real network boundary** — `compose.dev-c.yaml:51-68,80-99`; `web/nginx.conf:48-52,76-82`; `Documentation/DEPLOYMENT.md:317-328`
   - **What this is:** The dev stack publishes the UI, API, and Webhook on all host interfaces over HTTP. The Nginx `allow 10.0.0.0/8` directive has no `deny all`, so it is not an allowlist.
   - **Problem:** The defaults rely on an external firewall or reverse proxy for isolation and TLS; the quick start also documents direct LAN access.
   - **Fix:** Bind local-development ports to loopback by default. For analyst access, enforce the source network at the firewall/proxy and terminate HTTPS before traffic reaches the stack.
   - **If we skip it:** A host reachable from an untrusted network can expose services and transmit login/session traffic without transport encryption.

8. **Set private permissions when adopting an existing database** — `src/NocIfc.Migrator/Program.cs:41-54`; `src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.cs:30-46`; `Documentation/GETTING_STARTED.md:33-39`
   - **What this is:** The migrator sets mode `0600` only when it creates a new database; adopted and already-existing files keep their prior permissions.
   - **Problem:** A database created by an older runtime or under a permissive umask may remain readable by other host accounts. It contains password hashes and integration settings.
   - **Fix:** Apply private permissions to the database and SQLite sidecar files on every startup, and document a private data-directory mode.
   - **If we skip it:** Other users on a shared host may read sensitive application data from an existing database.

9. **Correct the Mimecast status feed** — `src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs:37-42`
   - **What this is:** The Mimecast provider entry currently points to the Cisco Meraki status feed.
   - **Problem:** Meraki incidents can be attributed to Mimecast, while Mimecast incidents are absent.
   - **Fix:** Use Mimecast's current status feed and assert provider-to-feed mappings in a small test.
   - **If we skip it:** Operators get misleading cloud-service status and miss Mimecast outages.

10. **Bound background brief generation and discard old progress** — `src/NocIfc.Api/Services/DashboardBriefGenerationState.cs:14-38,41-75`; `src/NocIfc.Api/Controllers/DashboardController.cs:151-209`
   - **What this is:** Each authorized generation request starts a new background task, and its progress entry is never removed.
   - **Problem:** Repeated requests can create concurrent, expensive LLM work; completed entries accumulate for the lifetime of the API process.
   - **Fix:** Cap concurrent generations and prune completed/failed progress entries after a short retention period.
   - **If we skip it:** Busy or repeatedly-clicked report pages can waste provider capacity and gradually consume API memory.

## Nice to have

11. **Clear the JavaScript dependency advisories** — `web/package-lock.json:2626-27,3545-67`
   - **What this is:** `npm audit` reports high advisories for locked `follow-redirects` 1.16.0 and `react-router` 7.18.4.
   - **Problem:** The production image serves a static bundle, and the React Router advisories concern server rendering, so runtime reachability was not established; the lockfile still reports high findings.
   - **Fix:** Update to patched releases and rerun the frontend build and audit; keep the SSR reachability caveat in the security record if it remains relevant.
   - **If we skip it:** Dependency checks remain noisy, and future server-side or Node use could make the affected paths relevant.

12. **Remove the unused Deck.gl widgets package** — `web/package.json:19`; `web/package-lock.json:104-116,3439-46`
   - **What this is:** `@deck.gl/widgets` is declared but has no imports in `web/src`; it brings in Preact, which otherwise has no consumer.
   - **Problem:** It adds installation and lockfile weight without supplying a feature.
   - **Fix:** Remove the direct dependency and regenerate the lockfile; Floating UI remains required by Headless UI.
   - **If we skip it:** Installs and dependency maintenance stay slightly larger than necessary.

Verdict: Okay for a single-host, trusted-LAN deployment after the Must fix items; not ready for unrestricted network exposure.

Lean: -25 lockfile lines, -2 npm packages possible.

Not checked: Live production database, integrations, firewall/TLS behavior, and browser-level proxy logging. The clean Docker .NET test target was reported at 440 passing tests; a bind-mounted run had two compatibility-test failures because ignored `data/noc_fusion.db` is at unsupported Alembic revision `20261105_0008`. npm advisory reachability was not verified in the final static image.
