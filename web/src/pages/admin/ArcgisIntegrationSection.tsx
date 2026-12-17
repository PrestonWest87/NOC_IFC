import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Database, Plus, Save, Trash2 } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { Checkbox, Field, Input, Select } from "../../components/ui/Form";
import { Panel } from "../../components/ui/PageShell";
import { SectionHeader } from "../../components/ui/SectionNav";
import api, { getApiErrorMessage } from "../../utils/api";
import { hasActionPermission, type PermissionUser } from "../../utils/permissions";
import { toast } from "../../utils/toast";

type LayerType = "point" | "cable";
type GeometryMode = "spatial" | "wkt" | "coordinates";
type PointKind = "SPLICE_POINT" | "HANDHOLE" | "";
type CableClass = "AERIAL" | "BURIED" | "";
type LengthUnit = "METERS" | "FEET" | "MILES" | "KILOMETERS";

type Connection = {
  serverName: string;
  ipAddress: string;
  instanceName: string;
  tcpPort: number | null;
  databaseName: string | null;
  username: string;
  requireTls: boolean | null;
};

type Column = {
  name: string;
  dataType: string;
  nullable: boolean;
  ordinalPosition: number;
  characterMaximumLength: number | null;
  numericPrecision: number | null;
  numericScale: number | null;
};

type TableSchema = {
  sourceWkid: number;
  geometryMode: GeometryMode;
  fields: Record<string, string>;
  selectedFields: string[];
  pointKindValues?: Record<string, PointKind>;
  classValues?: Record<string, CableClass>;
  measuredLengthUnit?: LengthUnit;
  existingStatusValues?: string[];
};

type TableRecord = {
  id: string;
  name: string;
  schemaName: string;
  tableName: string;
  layerType: LayerType;
  schemaJson: TableSchema;
};

type SettingsResponse = {
  connection: Connection | null;
  tables: TableRecord[];
  passwordConfigured: boolean;
};

type TableDraft = TableRecord & { columns?: Column[]; metadataStatus?: string; metadataErrorNumber?: number | null };
type ConnectionTestResponse = { status: string; providerErrorNumber: number | null };
type ColumnDiscoveryResponse = { status: string; columns: Column[]; providerErrorNumber: number | null };

type MappingRole = { key: string; label: string; optional?: boolean };

const SETTINGS_PATH = "/application-settings/fiber-network-database";
const MAX_TABLES = 10;
const DEFAULT_POINT_KIND_VALUES: Record<string, PointKind> = { "1": "SPLICE_POINT", "6": "HANDHOLE" };
const DEFAULT_CABLE_CLASS_VALUES: Record<string, CableClass> = { A: "AERIAL", B: "BURIED" };

const blankConnection: Connection = {
  serverName: "",
  ipAddress: "",
  instanceName: "",
  tcpPort: null,
  databaseName: "",
  username: "",
  requireTls: true,
};

function newTable(): TableDraft {
  return {
    id: `table-${newTableId()}`,
    name: "",
    schemaName: "dbo",
    tableName: "",
    layerType: "point",
    schemaJson: {
      sourceWkid: 26915,
      geometryMode: "spatial",
      fields: {},
      selectedFields: [],
      pointKindValues: { ...DEFAULT_POINT_KIND_VALUES },
      classValues: {},
    },
  };
}

function newTableId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
}

function connectionStatusMessage(status: string): string {
  switch (status) {
    case "AVAILABLE": return "The SQL Server accepted the read-only connection test.";
    case "CREDENTIALS_NOT_CONFIGURED": return "Save the SQL Server connection and password before testing.";
    case "INVALID_CONFIGURATION": return "Check the server name, IP, instance/port, catalog, and username fields.";
    case "AUTHENTICATION_FAILED": return "SQL Server rejected the login. Verify SQL authentication is enabled and the username/password are correct.";
    case "TLS_CERTIFICATE_FAILED": return "TLS certificate validation failed. Trust the issuing CA and ensure the certificate name matches the configured server name.";
    case "CONNECTION_TIMED_OUT": return "The connection timed out. Check the SQL TCP port and firewall; named instances also need SQL Browser UDP 1434.";
    case "GATEWAY_UNAVAILABLE": return "The fiber gateway service did not answer or rejected the API's token. Check the fiber-gateway container and that FIBER_GATEWAY_TOKEN matches for both services.";
    case "SERVER_UNREACHABLE": return "The SQL Server target could not be reached. Check the IP, TCP/IP listener, port, firewall, and named-instance SQL Browser access.";
    default: return "The SQL client returned an unclassified error. Confirm encrypted connections are supported and share the SQL error number with support.";
  }
}

function rolesFor(type: LayerType, geometryMode: GeometryMode): MappingRole[] {
  const geometry = geometryMode === "coordinates"
    ? [{ key: "latitudeColumn", label: "Latitude column" }, { key: "longitudeColumn", label: "Longitude column" }]
    : [{ key: "geometryColumn", label: geometryMode === "wkt" ? "WKT column" : "Geometry/geography column" }];
  return type === "point"
    ? [
      { key: "featureId", label: "Stable point ID" },
      { key: "displayName", label: "Display name" },
      { key: "pointKind", label: "Point subtype/code" },
      ...geometry,
    ]
    : [
      { key: "featureId", label: "Stable feature ID" },
      { key: "span", label: "Span" },
      { key: "section", label: "Section" },
      { key: "displayName", label: "Display name" },
      { key: "measuredLengthM", label: "Measured length source column" },
      { key: "class", label: "Cable class (aerial/buried)" },
      { key: "status", label: "Cable lifecycle status" },
      { key: "enabled", label: "Enabled flag (0 = disabled)", optional: true },
      ...geometry.filter(role => role.key === "geometryColumn"),
  ];
}

function suggestFieldsFromColumns(table: TableDraft, columns: Column[]): TableSchema {
  const available = new Map(columns.map(column => [column.name.toLowerCase(), column.name]));
  let geometryMode = table.schemaJson.geometryMode;
  const hasSpatialShape = columns.some(column => column.name.toLowerCase() === "shape"
    && ["geometry", "geography"].includes(column.dataType.toLowerCase()));
  if (table.layerType === "point" && geometryMode === "spatial" && !hasSpatialShape
    && available.has("lat") && available.has("long")) {
    geometryMode = "coordinates";
  }
  const suggestions: Record<string, string[]> = table.layerType === "point"
    ? {
      featureId: ["GlobalID"],
      displayName: ["stationID", "Address"],
      pointKind: ["Subtype"],
      ...(geometryMode === "coordinates" ? { latitudeColumn: ["LAT"], longitudeColumn: ["LONG"] } : {}),
    }
    : {
      featureId: ["GlobalID"],
      span: ["Span_Number", "Span_ID"],
      section: ["Section_ID"],
      displayName: ["facilityID", "Span_Number"],
      measuredLengthM: ["Mileage", "footage", "Kilometers", "meters"],
      class: ["class"],
      status: ["status"],
      enabled: ["Enabled"],
    };
  const fields = { ...table.schemaJson.fields };
  for (const [role, candidates] of Object.entries(suggestions)) {
    if (fields[role]) continue;
    const matched = candidates.map(candidate => available.get(candidate.toLowerCase())).find(Boolean);
    if (matched) fields[role] = matched;
  }

  if (geometryMode === "spatial" && !fields.geometryColumn) {
    const shape = columns.find(column => column.name.toLowerCase() === "shape"
      && ["geometry", "geography"].includes(column.dataType.toLowerCase()));
    if (shape) fields.geometryColumn = shape.name;
  }

  const pointKindValues = table.layerType === "point"
    ? Object.keys(table.schemaJson.pointKindValues ?? {}).length > 0 ? table.schemaJson.pointKindValues! : DEFAULT_POINT_KIND_VALUES
    : table.schemaJson.pointKindValues;
  const classValues = table.layerType === "cable"
    ? Object.keys(table.schemaJson.classValues ?? {}).length > 0 ? table.schemaJson.classValues! : DEFAULT_CABLE_CLASS_VALUES
    : table.schemaJson.classValues;
  const lengthColumn = fields.measuredLengthM?.toLowerCase();
  const measuredLengthUnit = table.layerType === "cable"
    ? table.schemaJson.measuredLengthUnit
      ?? (lengthColumn === "mileage" ? "MILES"
        : lengthColumn === "footage" ? "FEET"
          : lengthColumn === "kilometers" ? "KILOMETERS" : undefined)
    : table.schemaJson.measuredLengthUnit;

  return { ...table.schemaJson, fields, geometryMode, pointKindValues, classValues, measuredLengthUnit };
}

/** Settings → ArcGIS integration: the read-only SQL Server source of the fiber network (splices, handholes, cables). */
export function ArcgisIntegrationSection({ user }: { user: PermissionUser | null }) {
  return (
    <div className="grid gap-5">
      <SectionHeader title="ArcGIS integration"
        description="Read-only connection to the ArcGIS fiber network database used by the Fiber Incident Console map and route tracing. All SQL Server queries run in the separate fiber-gateway service." />
      <FiberNetworkSourcePanel user={user} />
    </div>
  );
}

function FiberNetworkSourcePanel({ user }: { user: PermissionUser | null }) {
  const canManage = hasActionPermission(user, "settings.application.manage");
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ["fiber-network-database"],
    queryFn: () => api.get<SettingsResponse>(SETTINGS_PATH).then(response => response.data),
  });
  const [connectionOverride, setConnectionOverride] = useState<Connection | null>(null);
  const [password, setPassword] = useState("");
  const [clearPassword, setClearPassword] = useState(false);
  const [tablesOverride, setTablesOverride] = useState<TableDraft[] | null>(null);
  const [newPointCodes, setNewPointCodes] = useState<Record<string, string>>({});
  const [newCableClassCodes, setNewCableClassCodes] = useState<Record<string, string>>({});
  const settings = query.data ?? { connection: null, tables: [], passwordConfigured: false };
  const connection = connectionOverride ?? settings.connection ?? blankConnection;
  const tables: TableDraft[] = tablesOverride ?? settings.tables.map(table => ({
    ...table,
    schemaJson: table.layerType === "cable" && table.schemaJson.classValues == null
      ? { ...table.schemaJson, classValues: { A: "AERIAL", B: "BURIED" } }
      : { ...table.schemaJson },
  }));
  const connectionHasUnsavedChanges = connectionOverride !== null || password.length > 0 || clearPassword;

  const updateConnection = (patch: Partial<Connection>) =>
    setConnectionOverride(current => ({ ...(current ?? settings.connection ?? blankConnection), ...patch }));

  const updateTable = (id: string, update: (table: TableDraft) => TableDraft) => {
    setTablesOverride(current => (current ?? settings.tables.map(table => ({ ...table })))
      .map(table => table.id === id ? update(table) : table));
  };

  const testConnection = useMutation({
    mutationFn: async () => (await api.post<ConnectionTestResponse>(`${SETTINGS_PATH}/test-connection`)).data,
    onSuccess: result => {
      const available = result.status === "AVAILABLE";
      toast({
        tone: available ? "success" : result.status === "CREDENTIALS_NOT_CONFIGURED" ? "warning" : "danger",
        title: available ? "Read-only SQL Server connection is available" : `Connection status: ${result.status}`,
        message: `${connectionStatusMessage(result.status)}${result.providerErrorNumber == null ? "" : ` (SQL error ${result.providerErrorNumber})`}`,
      });
    },
    onError: error => toast({ tone: "danger", title: "SQL Server connection failed", message: getApiErrorMessage(error) }),
  });

  const saveConnection = useMutation({
    mutationFn: async () => {
      const payload: Record<string, unknown> = {
        ...connection,
        ...(password.length > 0 ? { password } : {}),
        ...(clearPassword ? { clearPassword: true } : {}),
      };
      return api.put(`${SETTINGS_PATH}/connection`, payload);
    },
    onSuccess: async () => {
      setPassword("");
      setClearPassword(false);
      await queryClient.invalidateQueries({ queryKey: ["fiber-network-database"] });
      setConnectionOverride(null);
      toast({ tone: "success", title: "SQL Server connection saved" });
    },
    onError: error => toast({ tone: "danger", title: "Connection settings not saved", message: getApiErrorMessage(error) }),
  });

  const discoverColumns = useMutation({
    mutationFn: async ({ id, schemaName, tableName }: { id: string; schemaName: string; tableName: string }) => {
      const response = await api.post<ColumnDiscoveryResponse>(`${SETTINGS_PATH}/discover-columns`, { schemaName, tableName });
      return { id, result: response.data };
    },
    onSuccess: ({ id, result }) => {
      updateTable(id, table => ({
        ...table,
        columns: result.columns,
        metadataStatus: result.status,
        metadataErrorNumber: result.providerErrorNumber,
        schemaJson: result.status === "AVAILABLE"
          ? suggestFieldsFromColumns(table, result.columns)
          : table.schemaJson,
      }));
    },
    onError: (error, variables) => {
      updateTable(variables.id, table => ({ ...table, metadataStatus: "FAILED", metadataErrorNumber: undefined }));
      toast({ tone: "danger", title: "Column discovery failed", message: getApiErrorMessage(error) });
    },
  });

  const saveTables = useMutation({
    mutationFn: async () => api.put(`${SETTINGS_PATH}/tables`, {
      tables: tables.map(({ columns: _columns, metadataStatus: _status, metadataErrorNumber: _errorNumber, ...table }) => {
        // The input keeps blanks while typing ("101, "); the server accepts only non-empty codes.
        const statuses = table.schemaJson.existingStatusValues?.map(value => value.trim()).filter(Boolean);
        return { ...table, schemaJson: { ...table.schemaJson, existingStatusValues: statuses?.length ? statuses : undefined } };
      }),
    }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["fiber-network-database"] });
      setTablesOverride(null);
      toast({ tone: "success", title: "Table mappings saved" });
    },
    onError: error => toast({ tone: "danger", title: "Table mappings not saved", message: getApiErrorMessage(error) }),
  });

  if (query.isLoading) return <Panel title="ArcGIS fiber network database"><div className="h-24 animate-pulse rounded bg-line/30" /></Panel>;
  if (query.isError) return <Panel title="ArcGIS fiber network database"><Notice tone="danger">{getApiErrorMessage(query.error, "Database settings could not be loaded.")}</Notice></Panel>;

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Database className="size-4 text-fg-muted" aria-hidden />ArcGIS fiber network database</span>}
      description="Connect to SQL Server, discover configured table columns, and map read-only source data to ICM roles.">
      <div className="grid gap-5">
        {!canManage && <Notice>Read-only. Editing or querying the database requires Manage Application Settings.</Notice>}
        <Notice>
          IFC issues only <code>SELECT</code> and SQL Server metadata queries. No insert, update, delete, or schema-changing command is sent.
          Configure the SQL login with read-only permissions and metadata visibility for the selected tables. Save the connection first; <strong>Test connection</strong> and <strong>Discover columns</strong> then make explicit requests to the saved target.
        </Notice>
        <Notice tone="warning">Use the designated production-side dev environment for connection testing; do not point this local test checkout at production.</Notice>
        <Notice>Incident routes follow the shortest path over existing cables whose ends meet exactly at a mapped splice point or handhole, or at another cable's end.</Notice>

        <section className="grid gap-3 rounded border border-line bg-surface-raised p-4">
          <div>
            <h3 className="text-sm font-semibold text-fg">SQL Server connection</h3>
            <p className="mt-1 text-[11px] text-fg-muted">Named instances use SQL Browser/UDP 1434 unless a TCP port is supplied.</p>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Server name (TLS certificate name)" required>
              <Input value={connection.serverName} disabled={!canManage || saveConnection.isPending}
                onChange={event => updateConnection({ serverName: event.target.value })} placeholder="sql01.example.internal" />
            </Field>
            <Field label="Server IP address" required>
              <Input value={connection.ipAddress} disabled={!canManage || saveConnection.isPending}
                onChange={event => updateConnection({ ipAddress: event.target.value })} placeholder="10.0.0.15" />
            </Field>
            <Field label="SQL Server instance" hint="Leave blank only when using a fixed TCP port.">
              <Input value={connection.instanceName} disabled={!canManage || saveConnection.isPending}
                onChange={event => updateConnection({ instanceName: event.target.value })} placeholder="FIBER" />
            </Field>
            <Field label="TCP port (optional)" hint="When supplied, connects directly to IP:port and bypasses SQL Browser.">
              <Input type="number" min={1} max={65535} value={connection.tcpPort ?? ""} disabled={!canManage || saveConnection.isPending}
                onChange={event => updateConnection({ tcpPort: event.target.value ? Number(event.target.value) : null })} placeholder="Dynamic named-instance port" />
            </Field>
            <Field label="Database/catalog (optional)" hint="Blank uses the SQL login's default database until the catalog is confirmed.">
              <Input value={connection.databaseName ?? ""} disabled={!canManage || saveConnection.isPending}
                onChange={event => updateConnection({ databaseName: event.target.value })} placeholder="Database name" />
            </Field>
            <Field label="SQL username" required>
              <Input value={connection.username} disabled={!canManage || saveConnection.isPending}
                onChange={event => updateConnection({ username: event.target.value })} autoComplete="username" />
            </Field>
            <Field label="SQL password" hint={settings.passwordConfigured ? "Write-only. Leave blank to keep the saved password." : "Write-only; saved in application settings and never returned."}>
              <Input type="password" autoComplete="new-password" value={password}
                disabled={!canManage || saveConnection.isPending}
                onChange={event => { setPassword(event.target.value); if (event.target.value) setClearPassword(false); }} />
            </Field>
            {settings.passwordConfigured && canManage && (
              <div className="flex items-end">
                <Button size="sm" variant={clearPassword ? "danger" : "secondary"} disabled={saveConnection.isPending}
                  onClick={() => { setPassword(""); setClearPassword(value => !value); }}>
                  {clearPassword ? "Keep saved password" : "Clear saved password on save"}
                </Button>
              </div>
            )}
            <div className="grid gap-2 md:col-span-2">
              <Checkbox
                label="Require TLS encryption and validate the SQL Server certificate"
                checked={connection.requireTls !== false}
                disabled={!canManage || saveConnection.isPending}
                onChange={checked => updateConnection({ requireTls: checked })}
              />
              {connection.requireTls === false && (
                <Notice tone="warning">
                  TLS is not required, and certificate checks are skipped if the server forces TLS. SQL credentials may be sent unencrypted; use only in the isolated dev environment.
                </Notice>
              )}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {canManage && (
              <Button size="sm" variant="primary" icon={Save} loading={saveConnection.isPending}
                disabled={testConnection.isPending || saveConnection.isPending} onClick={() => saveConnection.mutate()}>
                Save connection
              </Button>
            )}
            <Button size="sm" variant="secondary" disabled={!canManage || !settings.passwordConfigured || connectionHasUnsavedChanges || saveConnection.isPending || testConnection.isPending}
              loading={testConnection.isPending} onClick={() => testConnection.mutate()}>
              Test connection
            </Button>
            <Badge tone={settings.passwordConfigured ? "success" : "neutral"}>
              SQL password {settings.passwordConfigured ? "configured" : "not configured"}
            </Badge>
          </div>
          {canManage && connectionHasUnsavedChanges && <p className="text-[11px] text-fg-muted">Save the changed connection details before testing them.</p>}
        </section>

        <section className="grid gap-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-fg">Source tables and column mappings</h3>
              <p className="mt-1 text-[11px] text-fg-muted">Add table mappings at any time. Save the connection password before discovering column metadata; discovery never reads table rows.</p>
            </div>
            {canManage && (
              <Button size="sm" variant="secondary" icon={Plus}
                disabled={tables.length >= MAX_TABLES || saveTables.isPending}
                onClick={() => setTablesOverride([...tables, newTable()])}>
                Add source table
              </Button>
            )}
          </div>

          {tables.map(table => {
            const roles = rolesFor(table.layerType, table.schemaJson.geometryMode);
            const mapped = new Set(Object.values(table.schemaJson.fields).filter(Boolean));
            const optionalColumns = table.columns?.filter(column => !mapped.has(column.name)) ?? [];
            const pointKindValues = table.schemaJson.pointKindValues ?? {};
            const classValues = table.schemaJson.classValues ?? {};
            return (
              <article key={table.id} className="grid gap-4 rounded border border-line bg-surface-raised p-4">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <h4 className="text-xs font-semibold text-fg">Source table</h4>
                  {canManage && (
                    <Button size="sm" variant="secondary" icon={Trash2} disabled={saveTables.isPending}
                      onClick={() => setTablesOverride(tables.filter(value => value.id !== table.id))}>
                      Remove
                    </Button>
                  )}
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <Field label="Display name" required>
                    <Input value={table.name} disabled={!canManage || saveTables.isPending}
                      onChange={event => updateTable(table.id, value => ({ ...value, name: event.target.value }))} />
                  </Field>
                  <Field label="Table role" required>
                    <Select value={table.layerType} disabled={!canManage || saveTables.isPending}
                      onChange={event => {
                        const layerType = event.target.value as LayerType;
                        updateTable(table.id, value => ({
                          ...value,
                          layerType,
                          schemaJson: {
                            ...value.schemaJson,
                            layerType,
                            geometryMode: layerType === "point" ? "spatial" : "spatial",
                            fields: {},
                            pointKindValues: layerType === "point" ? { ...DEFAULT_POINT_KIND_VALUES } : {},
                            classValues: layerType === "cable" ? { ...DEFAULT_CABLE_CLASS_VALUES } : {},
                            measuredLengthUnit: layerType === "cable" ? "MILES" : undefined,
                            selectedFields: [],
                          },
                        }));
                      }}>
                      <option value="point">Point / splice / handhole</option>
                      <option value="cable">Cable / span</option>
                    </Select>
                  </Field>
                  <Field label="Schema" required>
                    <Input value={table.schemaName} disabled={!canManage || saveTables.isPending}
                      onChange={event => updateTable(table.id, value => ({ ...value, schemaName: event.target.value }))}
                      placeholder="dbo" />
                  </Field>
                  <Field label="Table name" required>
                    <Input value={table.tableName} disabled={!canManage || saveTables.isPending}
                      onChange={event => updateTable(table.id, value => ({
                        ...value,
                        tableName: event.target.value,
                        columns: undefined,
                        metadataStatus: undefined,
                        metadataErrorNumber: undefined,
                      }))}
                      placeholder="FiberSplicePoints" />
                  </Field>
                  <div className="flex items-end gap-2">
                    <Button size="sm" variant="secondary" disabled={!canManage || !settings.passwordConfigured || !table.schemaName.trim() || !table.tableName.trim() || saveTables.isPending}
                      loading={discoverColumns.isPending && discoverColumns.variables?.id === table.id}
                      onClick={() => discoverColumns.mutate({ id: table.id, schemaName: table.schemaName, tableName: table.tableName })}>
                      Discover columns
                    </Button>
                    {table.metadataStatus === "AVAILABLE" && <Badge tone="success">{table.columns?.length ?? 0} columns</Badge>}
                  </div>
                  <Field label="Source WKID" hint="Coordinate reference for mapped spatial data; confirm from the database schema owner.">
                    <Input type="number" min={1} value={table.schemaJson.sourceWkid}
                      disabled={!canManage || saveTables.isPending}
                      onChange={event => updateTable(table.id, value => ({
                        ...value,
                        schemaJson: { ...value.schemaJson, sourceWkid: Number(event.target.value) || 0 },
                      }))} />
                  </Field>
                </div>

                {table.metadataStatus === "TABLE_NOT_FOUND_OR_NOT_VISIBLE" && <Notice tone="warning">Table not found or the read-only login cannot see its column metadata. Check the schema/table name and metadata permissions.</Notice>}
                {table.metadataStatus === "AUTHENTICATION_FAILED" && <Notice tone="danger">SQL authentication failed. Verify the saved username/password and read-only login status.</Notice>}
                {table.metadataStatus === "TLS_CERTIFICATE_FAILED" && <Notice tone="danger">TLS certificate validation failed. Trust the issuing CA and ensure the certificate name matches the configured server name.</Notice>}
                {table.metadataStatus === "CONNECTION_TIMED_OUT" && <Notice tone="danger">The connection timed out. Check the SQL TCP port/firewall and SQL Browser UDP 1434 for named instances.</Notice>}
                {table.metadataStatus === "SERVER_UNREACHABLE" && <Notice tone="danger">SQL Server could not be reached. Check the IP, TCP/IP listener, firewall, and named-instance SQL Browser access.</Notice>}
                {table.metadataStatus === "CREDENTIALS_NOT_CONFIGURED" && <Notice tone="warning">Save the SQL Server connection and read-only credentials before discovering columns.</Notice>}
                {table.metadataStatus === "INVALID_CONFIGURATION" && <Notice tone="danger">The saved SQL Server connection settings are invalid.</Notice>}
                {table.metadataStatus === "GATEWAY_UNAVAILABLE" && <Notice tone="danger">The fiber gateway service did not answer or rejected the API's token. Check the fiber-gateway container and FIBER_GATEWAY_TOKEN.</Notice>}
                {table.metadataStatus === "UNAVAILABLE" && <Notice tone="danger">SQL Server could not be reached. Check the IP, named instance, SQL Browser UDP 1434, TCP firewall, and TLS certificate.</Notice>}
                {table.metadataStatus === "OVER_LIMIT" && <Notice tone="danger">This table has more columns than the discovery limit.</Notice>}
                {table.metadataStatus === "FAILED" && <Notice tone="danger">Column discovery failed.</Notice>}
                {table.metadataErrorNumber != null && <p className="text-[11px] text-fg-muted">SQL error {table.metadataErrorNumber}</p>}

                <Field label="Geometry representation" required hint="Map SQL Server geometry/geography, WKT, or point coordinate columns as appropriate for the inspected schema.">
                  <Select value={table.schemaJson.geometryMode} disabled={!canManage || saveTables.isPending}
                    onChange={event => updateTable(table.id, value => ({
                      ...value,
                      schemaJson: { ...value.schemaJson, geometryMode: event.target.value as GeometryMode, fields: {} },
                    }))}>
                    <option value="spatial">SQL Server geometry/geography column</option>
                    <option value="wkt">WKT text column</option>
                    {table.layerType === "point" && <option value="coordinates">Latitude / longitude columns</option>}
                  </Select>
                </Field>

                <div className="grid gap-3 md:grid-cols-2">
                  {roles.map(role => {
                    const selected = table.schemaJson.fields[role.key] ?? "";
                    const columns = table.columns ?? [];
                    return (
                      <Field key={role.key} label={role.label} required={!role.optional}>
                        <Select value={selected} disabled={!canManage || saveTables.isPending || columns.length === 0}
                          onChange={event => updateTable(table.id, value => ({
                            ...value,
                            schemaJson: { ...value.schemaJson, fields: { ...value.schemaJson.fields, [role.key]: event.target.value } },
                          }))}>
                          <option value="">{!columns.length ? "Discover columns first" : role.optional ? "Not mapped" : "Select a column"}</option>
                          {columns.map(column => (
                            <option key={column.name} value={column.name}>{column.name} · {column.dataType}{column.nullable ? " nullable" : ""}</option>
                          ))}
                        </Select>
                      </Field>
                    );
                  })}
                </div>

                {table.layerType === "cable" && (
                  <Field label="Measured length unit" hint="The ICM provider normalizes this value to meters for totals, miles, and kilometers.">
                    <Select value={table.schemaJson.measuredLengthUnit ?? "METERS"} disabled={!canManage || saveTables.isPending}
                      onChange={event => updateTable(table.id, value => ({
                        ...value,
                        schemaJson: { ...value.schemaJson, measuredLengthUnit: event.target.value as LengthUnit },
                      }))}>
                      <option value="METERS">Meters</option>
                      <option value="FEET">Feet / footage</option>
                      <option value="MILES">Miles / mileage</option>
                      <option value="KILOMETERS">Kilometers</option>
                    </Select>
                  </Field>
                )}

                {table.layerType === "cable" && (
                  <Field label="Existing (in-service) status codes" hint="Comma-separated status values for built cables. Only these, and only cables not flagged disabled, are routed; others draw as proposed/disabled.">
                    <Input value={(table.schemaJson.existingStatusValues ?? ["101"]).join(", ")} placeholder="101"
                      disabled={!canManage || saveTables.isPending}
                      onChange={event => updateTable(table.id, value => ({
                        ...value,
                        schemaJson: { ...value.schemaJson, existingStatusValues: event.target.value.split(",").map(code => code.trimStart()) },
                      }))} />
                  </Field>
                )}

                {table.layerType === "point" && (
                  <div className="grid gap-3 rounded border border-line p-3">
                    <div>
                      <h5 className="text-xs font-semibold text-fg">Point kind source values</h5>
                      <p className="mt-1 text-[11px] text-fg-muted">Enter source codes and map them to IFC splice-point/handhole kinds. Values are not inferred from column names.</p>
                    </div>
                    {Object.entries(pointKindValues).map(([code, value]) => (
                      <Field key={code} label={`Source code ${code}`}>
                        <Select value={value} disabled={!canManage || saveTables.isPending}
                          onChange={event => updateTable(table.id, tableValue => ({
                            ...tableValue,
                            schemaJson: {
                              ...tableValue.schemaJson,
                              pointKindValues: { ...tableValue.schemaJson.pointKindValues, [code]: event.target.value as PointKind },
                            },
                          }))}>
                          <option value="">Choose IFC point kind</option>
                          <option value="SPLICE_POINT">Splice point</option>
                          <option value="HANDHOLE">Handhole</option>
                        </Select>
                      </Field>
                    ))}
                    {canManage && (
                      <div className="flex flex-wrap items-end gap-2">
                        <Field label="Add source code" className="min-w-48 flex-1">
                          <Input value={newPointCodes[table.id] ?? ""} disabled={saveTables.isPending}
                            onChange={event => setNewPointCodes(current => ({ ...current, [table.id]: event.target.value }))}
                            placeholder="Exact value from source data" />
                        </Field>
                        <Button size="sm" variant="secondary" disabled={!newPointCodes[table.id]?.trim() || saveTables.isPending}
                          onClick={() => {
                            const code = newPointCodes[table.id]?.trim();
                            if (!code) return;
                            updateTable(table.id, value => ({
                              ...value,
                              schemaJson: { ...value.schemaJson, pointKindValues: { ...value.schemaJson.pointKindValues, [code]: "" } },
                            }));
                            setNewPointCodes(current => ({ ...current, [table.id]: "" }));
                          }}>
                          Add code
                        </Button>
                      </div>
                    )}
                  </div>
                )}

                {table.layerType === "cable" && (
                  <div className="grid gap-3 rounded border border-line p-3">
                    <div>
                      <h5 className="text-xs font-semibold text-fg">Cable class source values</h5>
                      <p className="mt-1 text-[11px] text-fg-muted">Map each source code to Aerial or Buried. The supplied domain identifies A as Aerial and B as Buried; classify other source codes only when their meaning is confirmed.</p>
                    </div>
                    {Object.entries(classValues).map(([code, value]) => (
                      <Field key={code} label={`Source code ${code}`}>
                        <Select value={value} disabled={!canManage || saveTables.isPending}
                          onChange={event => updateTable(table.id, tableValue => ({
                            ...tableValue,
                            schemaJson: {
                              ...tableValue.schemaJson,
                              classValues: { ...tableValue.schemaJson.classValues, [code]: event.target.value as CableClass },
                            },
                          }))}>
                          <option value="">Choose cable class</option>
                          <option value="AERIAL">Aerial</option>
                          <option value="BURIED">Buried</option>
                        </Select>
                      </Field>
                    ))}
                    {canManage && (
                      <div className="flex flex-wrap items-end gap-2">
                        <Field label="Add source code" className="min-w-48 flex-1">
                          <Input value={newCableClassCodes[table.id] ?? ""} disabled={saveTables.isPending}
                            onChange={event => setNewCableClassCodes(current => ({ ...current, [table.id]: event.target.value }))}
                            placeholder="Exact value from source data" />
                        </Field>
                        <Button size="sm" variant="secondary" disabled={!newCableClassCodes[table.id]?.trim() || saveTables.isPending}
                          onClick={() => {
                            const code = newCableClassCodes[table.id]?.trim();
                            if (!code) return;
                            updateTable(table.id, value => ({
                              ...value,
                              schemaJson: { ...value.schemaJson, classValues: { ...value.schemaJson.classValues, [code]: "" } },
                            }));
                            setNewCableClassCodes(current => ({ ...current, [table.id]: "" }));
                          }}>
                          Add code
                        </Button>
                      </div>
                    )}
                  </div>
                )}

                {table.columns && table.columns.length > 0 && (
                  <div className="grid gap-2">
                    <div>
                      <h5 className="text-xs font-semibold text-fg">Additional columns</h5>
                      <p className="mt-1 text-[11px] text-fg-muted">Optional columns for future read-only ICM queries. Required mapped fields are included automatically.</p>
                    </div>
                    <div className="grid gap-2 sm:grid-cols-2">
                      {optionalColumns.map(column => (
                        <Checkbox key={column.name}
                          label={<span>{column.name} <span className="text-fg-muted">({column.dataType})</span></span>}
                          checked={table.schemaJson.selectedFields.includes(column.name)}
                          disabled={!canManage || saveTables.isPending}
                          onChange={checked => updateTable(table.id, value => ({
                            ...value,
                            schemaJson: {
                              ...value.schemaJson,
                              selectedFields: checked
                                ? [...new Set([...value.schemaJson.selectedFields, column.name])]
                                : value.schemaJson.selectedFields.filter(name => name !== column.name),
                            },
                          }))} />
                      ))}
                    </div>
                  </div>
                )}
              </article>
            );
          })}

          {canManage && tables.length > 0 && (
            <div className="flex justify-end">
              <Button size="sm" variant="primary" icon={Save} loading={saveTables.isPending}
                onClick={() => saveTables.mutate()}>
                Save table mappings
              </Button>
            </div>
          )}
        </section>
      </div>
    </Panel>
  );
}
