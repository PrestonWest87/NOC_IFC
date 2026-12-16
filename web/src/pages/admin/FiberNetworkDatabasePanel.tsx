import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Database, Plus, Save, Trash2 } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { Checkbox, Field, Input, Select } from "../../components/ui/Form";
import { Panel } from "../../components/ui/PageShell";
import api, { getApiErrorMessage } from "../../utils/api";
import { hasActionPermission, type PermissionUser } from "../../utils/permissions";
import { toast } from "../../utils/toast";

type LayerType = "point" | "cable";
type GeometryMode = "spatial" | "wkt" | "coordinates";
type PointKind = "SPLICE_POINT" | "HANDHOLE" | "";

type Connection = {
  serverName: string;
  ipAddress: string;
  instanceName: string;
  tcpPort: number | null;
  databaseName: string | null;
  username: string;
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

type TableDraft = TableRecord & { columns?: Column[]; metadataStatus?: string };
type ConnectionTestResponse = { status: string };
type ColumnDiscoveryResponse = { status: string; columns: Column[] };

type MappingRole = { key: string; label: string };

const SETTINGS_PATH = "/application-settings/fiber-network-database";
const MAX_TABLES = 10;

const blankConnection: Connection = {
  serverName: "",
  ipAddress: "",
  instanceName: "",
  tcpPort: null,
  databaseName: "",
  username: "",
};

function newTable(): TableDraft {
  return {
    id: `table-${crypto.randomUUID()}`,
    name: "",
    schemaName: "dbo",
    tableName: "",
    layerType: "point",
    schemaJson: {
      sourceWkid: 26915,
      geometryMode: "spatial",
      fields: {},
      selectedFields: [],
      pointKindValues: {},
    },
  };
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
      { key: "spanId", label: "Cable span ID" },
      { key: "displayName", label: "Display name" },
      { key: "measuredLengthM", label: "Measured length in meters" },
      { key: "fromNodeId", label: "From splice/node ID" },
      { key: "toNodeId", label: "To splice/node ID" },
      ...geometry.filter(role => role.key === "geometryColumn"),
    ];
}

export function FiberNetworkDatabasePanel({ user }: { user: PermissionUser | null }) {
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
  const settings = query.data ?? { connection: null, tables: [], passwordConfigured: false };
  const connection = connectionOverride ?? settings.connection ?? blankConnection;
  const tables: TableDraft[] = tablesOverride ?? settings.tables.map(table => ({ ...table }));

  const updateConnection = (patch: Partial<Connection>) =>
    setConnectionOverride(current => ({ ...(current ?? settings.connection ?? blankConnection), ...patch }));

  const updateTable = (id: string, update: (table: TableDraft) => TableDraft) => {
    setTablesOverride(current => (current ?? settings.tables.map(table => ({ ...table })))
      .map(table => table.id === id ? update(table) : table));
  };

  const testConnection = useMutation({
    mutationFn: async () => (await api.post<ConnectionTestResponse>(`${SETTINGS_PATH}/test-connection`)).data,
    onSuccess: result => {
      toast({
        tone: result.status === "AVAILABLE" ? "success" : "warning",
        title: result.status === "AVAILABLE" ? "Read-only SQL Server connection is available" : `Connection status: ${result.status}`,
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
    onSuccess: () => {
      setPassword("");
      setClearPassword(false);
      queryClient.invalidateQueries({ queryKey: ["fiber-network-database"] });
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
      updateTable(id, table => ({ ...table, columns: result.columns, metadataStatus: result.status }));
    },
    onError: (error, variables) => {
      updateTable(variables.id, table => ({ ...table, metadataStatus: "FAILED" }));
      toast({ tone: "danger", title: "Column discovery failed", message: getApiErrorMessage(error) });
    },
  });

  const saveTables = useMutation({
    mutationFn: async () => api.put(`${SETTINGS_PATH}/tables`, {
      tables: tables.map(({ columns: _columns, metadataStatus: _status, ...table }) => table),
    }),
    onSuccess: () => {
      setTablesOverride(null);
      queryClient.invalidateQueries({ queryKey: ["fiber-network-database"] });
      toast({ tone: "success", title: "Table mappings saved" });
    },
    onError: error => toast({ tone: "danger", title: "Table mappings not saved", message: getApiErrorMessage(error) }),
  });

  if (query.isLoading) return <Panel title="Fiber network database"><div className="h-24 animate-pulse rounded bg-line/30" /></Panel>;
  if (query.isError) return <Panel title="Fiber network database"><Notice tone="danger">{getApiErrorMessage(query.error, "Database settings could not be loaded.")}</Notice></Panel>;

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Database className="size-4 text-fg-muted" aria-hidden />Fiber network database</span>}
      description="Connect to SQL Server, discover configured table columns, and map read-only source data to ICM roles.">
      <div className="grid gap-5">
        {!canManage && <Notice>Read-only. Editing or querying the database requires Manage Application Settings.</Notice>}
        <Notice>
          IFC issues only `SELECT` and SQL Server metadata queries. No insert, update, delete, or schema-changing command is sent.
          Configure the SQL login with read-only permissions and metadata visibility for the selected tables. Saving settings does not connect; **Test connection** and **Discover columns** make explicit requests to the configured target.
        </Notice>
        <Notice tone="warning">This test checkout must not be pointed at production. Use a designated test SQL Server here; production connection testing belongs in the production environment.</Notice>
        <Notice tone="warning">ICM map and route reads remain pending until the actual geometry and cable endpoint columns are verified and the runtime mapping is implemented.</Notice>

        <section className="grid gap-3 rounded border border-line bg-surface-raised p-4">
          <div>
            <h3 className="text-sm font-semibold text-fg">SQL Server connection</h3>
            <p className="mt-1 text-[11px] text-fg-muted">Named instances use SQL Browser/UDP 1434 unless a TCP port is supplied. TLS certificate validation stays enabled.</p>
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
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {canManage && (
              <Button size="sm" variant="primary" icon={Save} loading={saveConnection.isPending}
                disabled={testConnection.isPending} onClick={() => saveConnection.mutate()}>
                Save connection
              </Button>
            )}
            <Button size="sm" variant="secondary" disabled={!canManage || !settings.passwordConfigured || saveConnection.isPending}
              loading={testConnection.isPending} onClick={() => testConnection.mutate()}>
              Test connection
            </Button>
            <Badge tone={settings.passwordConfigured ? "success" : "neutral"}>
              SQL password {settings.passwordConfigured ? "configured" : "not configured"}
            </Badge>
          </div>
        </section>

        <section className="grid gap-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-fg">Source tables and column mappings</h3>
              <p className="mt-1 text-[11px] text-fg-muted">Enter a schema/table name, discover column metadata, then map point or cable roles. Metadata discovery never reads table rows.</p>
            </div>
            {canManage && (
              <Button size="sm" variant="secondary" icon={Plus}
                disabled={!settings.passwordConfigured || tables.length >= MAX_TABLES || saveTables.isPending}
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
                            pointKindValues: {},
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
                      onChange={event => updateTable(table.id, value => ({ ...value, tableName: event.target.value, columns: undefined, metadataStatus: undefined }))}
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
                {table.metadataStatus === "CREDENTIALS_NOT_CONFIGURED" && <Notice tone="warning">Save the SQL Server connection and read-only credentials before discovering columns.</Notice>}
                {table.metadataStatus === "INVALID_CONFIGURATION" && <Notice tone="danger">The saved SQL Server connection settings are invalid.</Notice>}
                {table.metadataStatus === "UNAVAILABLE" && <Notice tone="danger">SQL Server could not be reached. Check the IP, named instance, SQL Browser UDP 1434, TCP firewall, and TLS certificate.</Notice>}
                {table.metadataStatus === "OVER_LIMIT" && <Notice tone="danger">This table has more columns than the discovery limit.</Notice>}
                {table.metadataStatus === "FAILED" && <Notice tone="danger">Column discovery failed.</Notice>}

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
                      <Field key={role.key} label={role.label} required>
                        <Select value={selected} disabled={!canManage || saveTables.isPending || columns.length === 0}
                          onChange={event => updateTable(table.id, value => ({
                            ...value,
                            schemaJson: { ...value.schemaJson, fields: { ...value.schemaJson.fields, [role.key]: event.target.value } },
                          }))}>
                          <option value="">{columns.length ? "Select a column" : "Discover columns first"}</option>
                          {columns.map(column => (
                            <option key={column.name} value={column.name}>{column.name} · {column.dataType}{column.nullable ? " nullable" : ""}</option>
                          ))}
                        </Select>
                      </Field>
                    );
                  })}
                </div>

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
