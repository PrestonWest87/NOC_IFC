# Quickstart: Fiber Incident Console Validation

This guide validates the planned feature using a disposable SQLite database, deterministic GIS fixtures, and a test email sender. It must not use production GIS credentials, production SMTP, or a live database.

## Prerequisites

- .NET SDK 10.0.100 selected by the repository's `global.json`.
- Node.js/npm compatible with `web/package-lock.json`.
- A deterministic fake GIS route with two connected spans, stable splice/span/handhole IDs, source geometries in WKID 26915, normalized WGS 84 output, `sdm_Cable.meters` values, and a source revision.
- A fake GIS settings fixture for `sdm_SplicePoint` (layer 3) and `sdm_Cable` (layer 0), each with its own source-to-IFC field mapping and one shared test login credential.
- Fake ArcGIS query pagination, an authoritative trace/relationship response with ordered span IDs, a fake token-exchange handler, and fake DNS/HTTP handlers for allowlisted hosts, redirects, and address-policy cases. Automated checks must not require live endpoints or credentials.
- A test sender; automated email checks must not require an SMTP relay.
- Never probe the supplied `gis.aecc.com` endpoints during local validation. Before live-adapter verification, the GIS owner must confirm the token authority/flow and trace/relationship contract for ordered spans, then provide approved nonproduction access. Do not invent route connectivity when these are unavailable.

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

Expected: domain/use-case tests cover state rules and length calculations; GIS tests use a fake provider for per-link field maps, pagination, WKID 26915 conversion, authoritative ordered traces, token exchange, and zero-as-unknown length; API tests cover each permission; migration tests cover the fresh and upgrade shapes; KMZ tests inspect a bounded archive; email tests use a fake sender and verify company-scoped details and partial failure. The feature filter must match the incident test namespace/classes added during implementation.

Build and lint the frontend:

```bash
cd web
npm ci
npm run build
npm run lint
```

Expected: TypeScript and the production bundle build successfully; lint reports no new issues.

## End-to-end acceptance scenarios

Use the fake GIS route, fake GIS settings links, and test sender in the API/browser test harness. No live email is sent, and no request is sent to the supplied GIS endpoints.

1. **Create and display**: Have the fake GIS trace return an ordered route between two GIS-provided splice IDs with two spans measured at 1,000 m and 3,000 m. Time from opening Add Incident to the confirmed route appearing; the workflow target is under 3 minutes. Confirm the incident is active, both spans appear red, A/Z and GIS labels are available, and frontend miles/km totals agree. Change the base fiber style and verify incident red/yellow/green overlays remain unchanged.
2. **Update across users**: Keep two test clients on the active board. Dispatch an AECC and contractor crew and verify both clients show updated totals within 5 seconds.
3. **Restore by splice-point range**: Select the splice-point pair covering the 1,000 m route segment and mark that range restored. Confirm its GIS spans are yellow, the 3,000 m span remains red, and restoration is 25%. Also restore a range spanning multiple GIS spans and verify all constituent spans update together; restore the remaining route and confirm it is green and restoration is 100%.
4. **Incomplete GIS data**: Return unavailable GIS/authentication or trace results when creating another incident. Confirm the incident is saved as pending, no route is fabricated, and timeline/crew updates still work. Return `sdm_Cable.meters` as zero/null and confirm it is treated as unknown and the percentage is marked incomplete rather than complete.
5. **Overlapping incidents**: Create two incidents referencing the same span. Confirm each retains its own restoration state and closing one does not remove the other incident's overlay or aggregate contribution.
6. **Email review and failure**: Link two companies' circuits, generate an editable update, and verify recipients/content are shown before sending and circuit details are company-scoped. When contacts are available, time from draft generation to delivery result; the workflow target is under 2 minutes. Simulate one company delivery failing; confirm the incident remains intact with explicit partial/failed history and a retryable draft.
7. **Close, archive, and retry KMZ**: Close with all spans restored, then confirm the incident leaves active totals/overlays and remains in history with its full timeline, contacts, brief, and KMZ. Validate the downloaded artifact with `unzip -t <incident.kmz>` and confirm it contains root `doc.kml`. Repeat closure while the fake GIS has no route geometry; verify closure succeeds and KMZ is unavailable. Make the fake GIS route available, invoke the authorized KMZ retry, and confirm the artifact records its source revision/time without changing the closed incident or restoration state. Validate the retried KMZ. Repeat closure with an unrepaired span and verify the confirmation prompt and unresolved status in the archive.
8. **Authorization**: Verify a view-only user can read allowed incident data but receives `403` for create/manage/close/send actions; verify an ungranted user cannot read the page data.
9. **GIS settings and destination policy**: In Settings → Application Settings, save only the two supplied test links with distinct source-to-IFC mappings and one shared credential. Verify each fixture uses its own mapping, valid links become enabled automatically with read-only per-link status, and settings reads expose no credential content. Verify malformed JSON preserves the last valid configuration; unapproved hosts/paths, userinfo, query/fragment targets, IP-literal hosts, and redirects are rejected without sending the GIS credential; settings reads/saves make no GIS request; and unconfirmed authentication remains `NOT_VERIFIED` without a live call.
10. **GIS pagination and limits**: Return more than 2,000 fake records with stable object IDs and source WKID 26915. Verify page ordering has no duplicates/gaps, normalized GeoJSON is WGS 84, and results over the aggregate feature/byte/time limits are rejected rather than partially rendered.
11. **DNS destination policy**: Use fake A/AAAA results to verify the client pins the connection to approved `gis.aecc.com` addresses, rejects loopback/link-local/metadata/special-purpose results, and permits a private range only when the owner explicitly approves it; do not perform live DNS lookups.

## SC-003 operator usability exercise

Run this separately from automated pre-merge checks once the map and legend are usable. The NOC lead defines the roster of all operators expected to receive the `Fiber Incident Console` page grant and invites every eligible operator. Each participant sees three fixture-backed routes—one unrepaired, one partially restored, and one fully restored—in randomized order, using the normal map and legend but without facilitator hints. Ask the participant to identify each route's restoration state. Count a participant as successful only if all three are correctly identified. Pass when at least 90% of the eligible roster succeeds; a nonparticipant counts as not demonstrated. Record eligible count, participation, and aggregate result, not participant names. If the threshold is missed, improve the map's state cues and repeat the exercise.

## Optional browser smoke

For UI review, run the API against the disposable database and an API test host configured with the fake provider/links. Do not query the supplied production GIS endpoints. In one terminal, start the API with the same `DATABASE_URL`; in another:

```bash
cd web
npm ci
npm run dev
```

Open the Vite URL, create an incident, inspect map/board updates, compose an email draft, and open the closed record in History. The normal Vite proxy targets the dev API on port 8102. Do not start the default Compose stack for this smoke check unless its `./data-dev` directory is a verified disposable copy.
