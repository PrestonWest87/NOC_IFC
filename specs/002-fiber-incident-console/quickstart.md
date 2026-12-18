# Quickstart: Fiber Incident Console Validation

This guide validates the planned feature using a disposable SQLite database, deterministic network-source fixtures, and a test email sender. It must not use production SQL credentials, production SMTP, or connect this test environment to the production database.

## Prerequisites

- .NET SDK 10.0.100 selected by the repository's `global.json`.
- Node.js/npm compatible with `web/package-lock.json`.
- A deterministic fake SQL metadata client for point/cable tables, column discovery, connection status, and table-role mappings.
- Fake network-provider route/layer fixtures with connected spans, stable splice/span IDs, source geometries, normalized WGS 84 output, measured lengths, and a source revision.
- Automated checks use no live SQL Server, production credential, or external database endpoint.
- A test sender; automated email checks must not require an SMTP relay.
- Never connect this test environment to the production SQL Server. Before runtime-provider verification, inspect the actual table geometry/WKID and cable endpoint columns in the intended environment. Do not invent route connectivity when these are unavailable.

## Safe local setup

Create a separate local database outside the repository. Do not point `DATABASE_URL` at `./data-dev`, `./data-dev-c`, a production database, or an existing operator database.

```bash
mkdir -p /tmp/noc-ifc-fiber-smoke
export DATABASE_URL="sqlite:////tmp/noc-ifc-fiber-smoke/noc_fusion.db"
export DEFAULT_ADMIN_PASSWORD="replace-with-a-local-only-password"
dotnet run --project src/NocIfc.Migrator
```

The migrator should create a fresh database and apply the latest EF Core migration. Migration tests also verify an existing compatible database is upgraded without changing prior incident-independent data.

## Automated checks

From the repository root:

```bash
dotnet restore NocIfc.sln
dotnet test NocIfc.sln --filter "FullyQualifiedName~FiberIncident"
```

Expected: domain/use-case tests cover company/type configuration, counted-group validation, server-timestamp milestones, terminal release, snapshots, and length calculations; network-provider tests use fake SQL-backed point/cable rows, geometry conversion, ordered endpoint topology, and zero-as-unknown length; SQL setup tests use fake connection/metadata responses; API tests cover each permission; migration tests cover fresh and upgrade shapes; KMZ tests inspect a bounded archive; email tests use a fake sender and verify company-scoped details and partial failure.

Build and lint the frontend:

```bash
cd web
npm ci
npm run build
npm run lint
```

Expected: TypeScript and the production bundle build successfully; lint reports no new issues.

## End-to-end acceptance scenarios

Use the fake SQL-backed network source and test sender in the API/browser test harness. No live email is sent, and no database connection is made from the test environment.

1. **Create and display**: Have the fake network source return an ordered route between two configured splice IDs with two spans measured at 1,000 m and 3,000 m. Time from opening Add Incident to the confirmed route appearing; the workflow target is under 3 minutes. Confirm the incident is active, both spans appear red, A/Z and source labels are available, and frontend miles/km totals agree. Change the base fiber style and verify incident red/yellow/green overlays remain unchanged.
2. **Group contacts, counted staffing and release**: In Companies & Crew Types, configure a type name only. Create an incident group with a count of three, two roster lead names, a blank primary lead name, and a valid phone; confirm a valid email-only contact is also accepted. Try submitting a group with neither contact method and one with an invalid email, and confirm the UI shows errors beside the relevant fields. Edit the primary lead contact and verify it remains separate from the roster. Keep two test clients on the active board, record Dispatched, and verify both clients show the group totals within 5 seconds. Record Released without Work completed; verify the group is terminal and no longer counts as deployed or incomplete.
3. **Damage details and splice-point restoration**: With the incident detail dialog open, add a connected damage route and confirm its newly affected source spans appear immediately without closing/reopening it. Confirm the Affected spans section collapses and paginates at 25 spans. Select the splice-point pair covering the 1,000 m route segment and mark that range restored. Confirm its source spans are yellow, the 3,000 m span remains red, and restoration is 25%. Also restore a range spanning multiple spans and verify all constituent spans update together; restore the remaining route and confirm it is green and restoration is 100%.
4. **Incomplete source data**: Return unavailable SQL/source or route results when creating another incident. Confirm the incident is saved as pending, no route is fabricated, and timeline/crew updates still work. Return a configured measured-length value as zero/null and confirm it is treated as unknown and the percentage is marked incomplete rather than complete.
5. **Overlapping incidents**: Create two incidents referencing the same span. Confirm each retains its own restoration state and closing one does not remove the other incident's overlay or aggregate contribution.
6. **Email review and failure**: Link two companies' circuits, generate an editable update, and verify recipients/content are shown before sending and circuit details are company-scoped. When contacts are available, time from draft generation to delivery result; the workflow target is under 2 minutes. Simulate one company delivery failing; confirm the incident remains intact with explicit partial/failed history and a retryable draft.
7. **Close, archive, and retry KMZ**: With AI configured, close with all spans restored and confirm closure returns without waiting for the LLM, starts background generation, and provides a generation ID. Open the incident's AI brief from History and verify progress/results, then confirm the factual close-out, full timeline, contacts, AI brief, and KMZ are available. The AI brief should describe route/section ranges and totals rather than enumerate every span or splice point. Validate the downloaded artifact with `unzip -t <incident.kmz>` and confirm it contains root `doc.kml`. Repeat closure while the fake source has no route geometry; verify closure succeeds and KMZ is unavailable. Make the fake source route available, invoke the authorized KMZ retry, and confirm the artifact records its source revision/time without changing the closed incident or restoration state. Validate the retried KMZ. Repeat closure with an unrepaired span and verify the confirmation prompt and unresolved status in the archive. If AI generation fails, confirm closure and the factual archive remain intact and a prior saved AI brief is preserved.
8. **Authorization**: Verify a view-only user can read allowed incident data but receives `403` for create/manage/close/send actions; verify an ungranted user cannot read the page data.
9. **SQL Server connection setup**: In Settings → Application Settings, save a fake server/IP/named-instance/catalog and SQL username/password, then test the connection through a fake provider. Verify reads expose only the username and password-configured flag. Use a read-only login with trusted TLS in any later environment validation; do not enter production credentials in this test environment.
10. **Manual table/column mapping**: Enter schema/table names for point and cable sources. Use fake metadata responses for `INFORMATION_SCHEMA.COLUMNS`; map stable IDs, names, point kind, geometry/coordinates, cable length, and from/to node IDs, then select optional fields. Verify table names are parameterized, selected columns and mappings persist per table, invalid mappings preserve the last valid configuration, and no table row values are returned by discovery.
11. **Read-only guarantee**: Assert the SQL connection test is `SELECT 1` and metadata discovery is a parameterized `SELECT` from `INFORMATION_SCHEMA.COLUMNS`; verify there is no SQL command or API operation for insert/update/delete/DDL. Do not connect this test environment to the production SQL Server. Runtime ICM map/route use stays pending until the actual geometry and topology schema is reviewed.

## SC-003 operator usability exercise

Run this separately from automated pre-merge checks once the map and legend are usable. The NOC lead defines the roster of all operators expected to receive the `Fiber Incident Console` page grant and invites every eligible operator. Each participant sees three fixture-backed routes—one unrepaired, one partially restored, and one fully restored—in randomized order, using the normal map and legend but without facilitator hints. Ask the participant to identify each route's restoration state. Count a participant as successful only if all three are correctly identified. Pass when at least 90% of the eligible roster succeeds; a nonparticipant counts as not demonstrated. Record eligible count, participation, and aggregate result, not participant names. If the threshold is missed, improve the map's state cues and repeat the exercise.

## Optional browser smoke

For UI review, run the API against the disposable local database and a test host configured with the fake network provider. Do not connect this test environment to the production SQL Server. In one terminal, start the API with the same `DATABASE_URL`; in another:

```bash
cd web
npm ci
npm run dev
```

Open the Vite URL, create an incident, inspect map/board updates, compose an email draft, and open the closed record in History. The normal Vite proxy targets the dev API on port 8102. Do not start the default Compose stack for this smoke check unless its `./data-dev` directory is a verified disposable copy.
