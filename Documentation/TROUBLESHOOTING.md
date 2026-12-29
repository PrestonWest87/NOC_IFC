# Troubleshooting Runbook

Use the narrowest check first. Capture timestamps, container status, the affected feature, and relevant log lines before restarting services.

## First Response

```bash
./compose-main.sh ps
./compose-main.sh logs --tail=200 api
./compose-main.sh logs --tail=200 worker
./compose-main.sh logs --tail=200 webhook
curl -i http://localhost:8101/health
curl -i http://localhost:8101/ready
./compose-main.sh stats --no-stream
```

## API or Web UI Is Unavailable

Check `/health` for process liveness and `/ready` for database readiness. If `/ready` returns `503`, inspect API logs for schema, permissions, or database-lock errors. If the API is healthy but the UI is blank, inspect browser developer-console errors and rebuild the production frontend:

```bash
./compose-main.sh up --build -d --force-recreate web
```

For a port conflict:

```bash
ss -ltnp | grep -E ':8100|:8101|:8501|:5173'
./compose-main.sh down
./compose-main.sh up -d
```

## No Articles or Stale Feeds

1. Confirm the worker is running: `./compose-main.sh ps`.
2. Read `./compose-main.sh logs --tail=300 worker` for DNS, timeout, parser, or database errors.
3. Confirm active `FeedSource` rows in Settings.
4. Check system time and outbound HTTPS access.
5. Confirm the worker can open the database volume and that SQLite is not locked.
6. Check whether the feed is returning valid RSS/Atom rather than an HTML block page.

The RSS path downloads in chunks of five, scores bounded title/summary text contextually, and skips links seen in the last seven days. Successful empty polls and failures are recorded separately from API/Worker health. A feed can be reachable while producing zero new records because all links are duplicates.

## Perimeter Crime Fetch Fails or Adds No Incidents

For a manual refresh, read API logs; for a scheduled run, read Worker logs. The sync records the provider HTTP status, declared and received response size, duration, CAD row counts, invalid/old/duplicate/malformed row counts, geocoding outcomes, and alert-delivery totals. A failure line names the stage (request, response validation/read/parse, persistence, or alert dispatch) and includes the sanitized exception details. The refresh toast distinguishes provider HTTP failures, connectivity/TLS failures, timeouts, invalid JSON, and invalid/oversized responses.

The CAD POST targets `https://web.littlerock.gov/pub/Home/CadEvents` with an explicit empty body. The previous `web.littlerock.state.ar.us` hostname no longer matches the provider's certificate. The client now requires normal TLS hostname/chain validation and logs certificate policy errors when validation fails.

Geocoding errors are non-fatal and use an approximate headquarters-proximate coordinate. A `Crime geocoding used approximate...` warning reports timeout, HTTP-status, empty-candidate, malformed-response, and request-error counts. No source incident addresses, recipient values, or response bodies are logged.

The API, Worker, Webhook, and Migrator redact structured `ILogger` fields before rendering them, then redact direct console output at the process boundary. The React app applies the same protections to browser console methods. Redaction covers IP/MAC addresses, common credential and token formats, credential-like fields and URL parameters, email addresses, phone numbers, and precise coordinate pairs. The web Nginx access log records only timestamp, method, status, response size, and duration; its built-in unsanitizable error format is disabled. Use the stage, status, duration, and aggregate counters for diagnosis rather than adding raw provider data to logs.

## Elastic Sync Endpoint Returns an Error

Use `POST /api/v1/hunting/sync-elastic-cache?hours_back=24` from the Threat Hunting workspace. A blank effective Elastic URL disables scheduled sync; the manual endpoint reports that configuration state. Check Settings > Application Settings > Notification destinations and Elastic integration first, including whether each value comes from the database or environment. The worker runs a sync every six minutes and logs the endpoint host, page counts, and request errors (never the API key). Check `./compose-main.sh logs --tail=300 worker` for connection, authentication, mapping, or database details. In Docker, `localhost` points to the API/worker container, so configure an Elastic URL reachable from both containers. Verify the API key, TLS/CA settings, and network reachability. The sync uses scroll pagination and does not sort on `_id`.

## Scores Are Zero or Unexpected

Open the article's Unscored or score-assessment details first. `unscored` means usable title/summary evidence was unavailable or scoring failed; `uncertain` means relevance/evidence was insufficient for a confident independent risk contribution. Check the article text, source tier, and per-source freshness shown in Global assessment evidence. Keyword weights are one contextual input, not the complete score. Keyword changes affect new assessments; they do not recalculate history at startup.

Historical `legacy_score` is retained for comparison and is not treated as an automated score or known boost. To re-assess retained rows, use the offline Migrator rescore command with a verified backup and all writers stopped; the dry run reports pending/legacy/unscored rows. A nonzero apply result with `UnscoredCount` or `RemainingCount` means rows can be retried after their inputs or failure are corrected. Existing databases may retain legacy feedback values, but they are no longer read or updated.

## Worker Repeatedly Restarts or Jobs Do Not Run

```bash
./compose-main.sh logs --tail=300 worker
```

Look for import errors, database initialization failures, unhandled scheduler startup errors, and memory termination. The worker uses a two-thread executor and skips a job when the same function is already running. A long external request can therefore explain a missing subsequent run without indicating a scheduler failure.

## Database Locked, Missing Columns, or Migration Errors

```bash
./compose-main.sh logs --tail=300 api | grep -iE 'database|sqlite|migration|column|locked'
```

Back up first. Confirm the `migrate` service and the API, worker, and webhook share the intended SQLite file, then read `./compose-main.sh logs migrate`. If `migrate` exited 1, the hosts did not start. The log names the unsupported Alembic revision, lists schema differences for a refused adoption, or shows the failing EF migration (whose transaction was rolled back). If `/ready` returns 503 while `migrate` succeeded, the database is at a different migration than the running build: rerun `./compose-main.sh up -d` after deploying the matching images. Never edit `__EFMigrationsHistory` or `alembic_version`, or drop columns, as a repair shortcut. Follow [Migration Compatibility](MIGRATION_COMPATIBILITY.md).

## WebSocket Disconnects or No Live Updates

1. Confirm the API is ready.
2. Confirm the browser has a valid session token.
3. Verify the client connects to `/ws?token=<token>` through the correct host/proxy.
4. Check API logs for close code `1008` (authentication) or `1009` (message too large).
5. Confirm the reverse proxy supports HTTP/1.1 upgrade headers.

The server broadcasts every 10 seconds only when clients are connected. Client-to-server RCA messages require `aiops.tickets.dispatch`.

## SolarWinds Webhook Failures

```bash
curl -i http://localhost:8100/health
./compose-main.sh logs --tail=300 webhook
```

Check port/firewall routing, JSON content type, body size, HMAC secret/header names, timestamp skew, and whether `ALLOW_UNSIGNED_WEBHOOKS` matches the migration state. The listener accepts the request before background processing completes; a successful HTTP response does not prove that persistence or correlation succeeded. Search subsequent webhook logs for extraction, classification, and database errors.

## Fiber Map, Route Tracing, or ArcGIS Integration Says Gateway Unavailable

All fiber SQL Server traffic goes through the `fiber-gateway` container, which shares the API container's network and listens on `127.0.0.1:8103`.

- `GATEWAY_UNAVAILABLE` in Administration → ArcGIS integration, or `fiber_gateway_*` codes on the fiber map and route checks, mean the gateway did not answer; a SQL Server problem shows its own status (for example `AUTHENTICATION_FAILED`).
- `fiber_gateway_not_configured` or `fiber_gateway_unauthorized`: set the same `FIBER_GATEWAY_TOKEN` for both services in `.env`, then `./compose-main.sh up -d api fiber-gateway`.
- `fiber_gateway_unavailable`: check `./compose-main.sh ps fiber-gateway` and `./compose-main.sh logs fiber-gateway`. After `./compose-main.sh restart api` the gateway logs "No network interface is up", exits, and restarts within about 5 seconds. When the API container is recreated instead (`./compose-main.sh up --build -d api` without naming the gateway), Docker cannot restart the gateway, because its network belonged to the removed container; `./compose-main.sh ps -a` shows it exited, and `./compose-main.sh up -d fiber-gateway` brings it back. A full `./compose-main.sh up --build -d` recreates both.
- `fiber_gateway_timeout`: the SQL Server answered too slowly for the API's 90-second limit; check SQL Server load and the gateway log.

## No Emails, Tickets, or On-Page Alerts

1. In Settings > AI & SMTP, confirm SMTP is enabled with a server and sender, and use Send Test Email after saving the configuration. The result and the API/Worker log line `SMTP delivery failed server=… reason=…` give the exact cause. `SMTP TLS handshake failed` means the relay certificate was rejected: install the relay's internal CA in the containers, or set `SMTP_TLS_VALIDATION=no-revocation` when only the revocation check fails (for example, no route to CRL/OCSP endpoints) or `none` to accept any certificate. Port 465 uses implicit TLS; other ports must offer STARTTLS. Installs that used the retired Gmail sender must configure the SMTP relay; Gmail settings were removed by migration `RemoveGmailSender`.
2. Confirm the effective recipient destinations in Settings > Application Settings; unset database overrides use `RISK_ALERT_RECIPIENTS`, `REMEDYFORCE_TICKET_EMAIL`, `NOC_NOTIFY_EMAIL`, `NOC_ONPAGE_EMAIL`, and `ITNETWORK_ONPAGE_EMAIL` from the environment.
3. Read worker logs for `SMTP Error`, `missing`, or `Skipping` messages.
4. Confirm the event is in the applicable Central-time day/after-hours window and has passed its tier wait.
5. Check node cooldown, site mute, `is_ticketed`, and resolution status.

The escalation job skips when the effective Remedyforce destination is missing. Daily email skips when no saved unified brief or no effective risk-recipient setting exists.

## LLM Briefs Time Out or Are Empty

Check the selected provider, model, endpoint reachability from the API container, API key, context window, and worker logs. Ollama native requires `/api/chat`; Ollama OpenAI-compatible and vLLM use `/v1/chat/completions`. In Docker, use a reachable service name or host gateway rather than container-local `localhost`. The map/reduce pipeline chunks content and stores generation progress; inspect the corresponding status endpoint and generation ID in browser session storage. Reduce input volume or context size through application settings before increasing job frequency. A fallback response may be generated when the LLM exceeds the request budget.

Identical successful, complete requests can return the six-hour SQLite completion-cache result. If evidence or provider settings changed, confirm the rendered request inputs differ; cache keys bind provider/request settings and message content. Failed, empty, or incomplete outputs are not cached. Cache failures are logged and fall through to provider inference. See [LLM Pipeline](LLM_PIPELINE.md).

## Regional Map Has No Hazards or Wrong Affected Sites

Check Worker logs and cached GeoJSON timestamps. Confirm external NWS/SPC/USGS access and site latitude/longitude. The compile-map response is positional; a frontend/backend mismatch can render valid data incorrectly. Verify the six response positions in [Architecture](ARCHITECTURE.md) and inspect the browser network response.

## Atmos Weather Forecast Is Unavailable

The seven-day forecast needs a saved numeric latitude and longitude for the selected monitored site. The tab now distinguishes missing/out-of-range coordinates from a failed NWS lookup. For provider failures, check API logs for the NWS point-lookup or forecast HTTP status; failed results are not cached, so a later poll retries automatically. A known Little Rock point should resolve through `https://api.weather.gov/points/{lat},{lon}`.

## Recovery Escalation

If a restart does not resolve the issue, preserve logs and database backup, identify the first failing timestamp, compare API/worker/webhook versions, and isolate external dependencies with a direct connectivity test. Do not reset the database as a first response.
