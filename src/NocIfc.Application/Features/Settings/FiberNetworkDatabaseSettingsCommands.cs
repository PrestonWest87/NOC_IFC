using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using NocIfc.Application.Abstractions.Settings;

namespace NocIfc.Application.Features.Settings;

public sealed class FiberNetworkDatabaseSettingsCommands(
    IFiberNetworkDatabaseSettingsStore settings,
    ISqlServerReadOnlyMetadataClient sqlServer,
    ISqlServerFiberTopologyDiagnosticClient? topologyDiagnostic = null)
{
    public const int MaximumConnectionJsonLength = 16_384;
    public const int MaximumTablesJsonLength = 1_000_000;
    public const int MaximumPasswordLength = 2_048;
    public const int MaximumTables = 10;
    private const int MaximumSelectedFields = 100;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public async Task<FiberNetworkDatabaseSettingsView> GetAsync(CancellationToken cancellationToken)
    {
        var stored = await settings.GetAsync(cancellationToken);
        var connection = DeserializeConnection(stored.ConnectionJson);
        var tables = DeserializeTables(stored.TablesJson);
        return new FiberNetworkDatabaseSettingsView(connection, tables, stored.PasswordConfigured);
    }

    public async Task SaveConnectionAsync(
        FiberNetworkDatabaseConnectionUpdate update,
        int actorUserId,
        string updatedBy,
        CancellationToken cancellationToken)
    {
        var connection = ValidateConnection(update.Connection);
        var password = string.IsNullOrEmpty(update.Password) ? null : update.Password;
        if (password?.Length > MaximumPasswordLength)
        {
            throw new ArgumentException($"password must be no longer than {MaximumPasswordLength} characters.");
        }
        if (update.ClearPassword && password is not null)
        {
            throw new ArgumentException("Do not provide a password when ClearPassword is set.");
        }

        var current = await settings.GetAsync(cancellationToken);
        var previousConnection = DeserializeConnection(current.ConnectionJson);
        if (password is null
            && !update.ClearPassword
            && current.PasswordConfigured
            && previousConnection is not null
            && !previousConnection.Username.Equals(connection.Username, StringComparison.Ordinal))
        {
            throw new ArgumentException("Enter the password when changing the SQL Server username.");
        }

        var json = JsonSerializer.Serialize(connection);
        if (json.Length > MaximumConnectionJsonLength)
        {
            throw new ArgumentException($"SQL Server connection settings exceed {MaximumConnectionJsonLength} characters.");
        }

        await settings.SaveConnectionAsync(
            json,
            password,
            update.ClearPassword,
            updatedBy,
            actorUserId,
            cancellationToken);
    }

    public async Task SaveTablesAsync(
        IReadOnlyList<FiberNetworkTableDefinition> tableDefinitions,
        int actorUserId,
        string updatedBy,
        CancellationToken cancellationToken)
    {
        var tables = ValidateTables(tableDefinitions);
        var json = JsonSerializer.Serialize(tables);
        if (json.Length > MaximumTablesJsonLength)
        {
            throw new ArgumentException($"SQL Server table mappings exceed {MaximumTablesJsonLength} characters.");
        }
        await settings.SaveTablesAsync(json, updatedBy, actorUserId, cancellationToken);
    }

    public async Task<SqlServerConnectionTestResult> TestConnectionAsync(CancellationToken cancellationToken)
    {
        var stored = await settings.GetAsync(cancellationToken);
        var connection = DeserializeConnection(stored.ConnectionJson);
        var password = await settings.GetPasswordForProviderAsync(cancellationToken);
        if (connection is null || string.IsNullOrEmpty(password))
        {
            return new SqlServerConnectionTestResult(SqlServerMetadataStatus.CredentialsNotConfigured);
        }
        try
        {
            connection = ValidateConnection(connection);
        }
        catch (ArgumentException)
        {
            return new SqlServerConnectionTestResult(SqlServerMetadataStatus.InvalidConfiguration);
        }
        return await sqlServer.TestConnectionAsync(connection, password, cancellationToken);
    }

    public async Task<SqlServerColumnDiscoveryResult> DiscoverColumnsAsync(
        string? schemaName,
        string? tableName,
        CancellationToken cancellationToken)
    {
        var schema = RequiredIdentifier(schemaName, "schemaName");
        var table = RequiredIdentifier(tableName, "tableName");
        var stored = await settings.GetAsync(cancellationToken);
        var connection = DeserializeConnection(stored.ConnectionJson);
        var password = await settings.GetPasswordForProviderAsync(cancellationToken);
        if (connection is null || string.IsNullOrEmpty(password))
        {
            return new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.CredentialsNotConfigured, []);
        }
        try
        {
            connection = ValidateConnection(connection);
        }
        catch (ArgumentException)
        {
            return new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.InvalidConfiguration, []);
        }
        return await sqlServer.DiscoverColumnsAsync(connection, password, schema, table, cancellationToken);
    }

    public async Task<SqlServerTopologyDiagnosticResult> DiagnoseTopologyAsync(CancellationToken cancellationToken)
    {
        var stored = await settings.GetAsync(cancellationToken);
        SqlServerConnectionInfo? connection;
        try
        {
            connection = DeserializeConnection(stored.ConnectionJson);
        }
        catch (JsonException)
        {
            return TopologyFailure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration, "Saved SQL Server connection settings are not valid JSON.");
        }
        catch (InvalidOperationException)
        {
            return TopologyFailure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration, "Saved SQL Server connection settings are invalid or exceed their storage bound.");
        }

        var password = await settings.GetPasswordForProviderAsync(cancellationToken);
        if (connection is null || string.IsNullOrEmpty(password))
        {
            return TopologyFailure(
                SqlServerTopologyDiagnosticStatus.CredentialsNotConfigured,
                "Save the SQL Server connection and read-only password first.");
        }
        if (topologyDiagnostic is null)
        {
            return TopologyFailure(SqlServerTopologyDiagnosticStatus.Unavailable, "The topology diagnostic service is not registered.");
        }

        try
        {
            connection = ValidateConnection(connection);
        }
        catch (ArgumentException exception)
        {
            return TopologyFailure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration, exception.Message);
        }

        IReadOnlyList<FiberNetworkTableDefinition> rawTables;
        try
        {
            rawTables = DeserializeTables(stored.TablesJson);
        }
        catch (JsonException)
        {
            return TopologyFailure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration, "Saved source table mappings are not valid JSON.");
        }
        catch (InvalidOperationException)
        {
            return TopologyFailure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration, "Saved source table mappings are invalid or exceed their storage bound.");
        }

        IReadOnlyList<FiberNetworkTableDefinition> tables;
        try
        {
            tables = ValidateTables(rawTables);
        }
        catch (ArgumentException exception)
        {
            return TopologyFailure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration, exception.Message);
        }

        var pointTables = tables.Where(table => string.Equals(table.LayerType, "point", StringComparison.OrdinalIgnoreCase)).ToArray();
        var cableTables = tables.Where(table => string.Equals(table.LayerType, "cable", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (pointTables.Length != 1 || cableTables.Length != 1)
        {
            return TopologyFailure(
                SqlServerTopologyDiagnosticStatus.InvalidConfiguration,
                "Configure exactly one point source table and one cable source table before running the topology check.");
        }
        return await topologyDiagnostic.DiagnoseAsync(
            connection,
            password,
            pointTables[0],
            cableTables[0],
            cancellationToken);
    }

    private static SqlServerTopologyDiagnosticResult TopologyFailure(
        SqlServerTopologyDiagnosticStatus status,
        string? message = null) =>
        new(status, 0, 0, 0, 0, 0, 0, false, [], Message: message);

    private static SqlServerConnectionInfo ValidateConnection(SqlServerConnectionInfo connection)
    {
        var serverName = Required(connection.ServerName, "serverName", 255);
        if (!IsValidServerName(serverName))
        {
            throw new ArgumentException("serverName must be a DNS or NetBIOS server name.");
        }

        var ipText = Required(connection.IpAddress, "ipAddress", 64);
        if (!IPAddress.TryParse(ipText, out var address) || IsDisallowedAddress(address))
        {
            throw new ArgumentException("ipAddress must be a unicast SQL Server address (loopback and link-local addresses are not allowed).");
        }

        var instance = connection.InstanceName?.Trim() ?? "";
        if (connection.TcpPort is null && (instance.Length is 0 or > 16 || instance.Any(character =>
                !(char.IsAsciiLetterOrDigit(character) || character is '_' or '$' or '-'))))
        {
            throw new ArgumentException("instanceName must contain 1–16 SQL Server instance-name characters when no TCP port is set.");
        }
        if (connection.TcpPort is < 1 or > 65_535)
        {
            throw new ArgumentException("tcpPort must be from 1 to 65535.");
        }

        var databaseName = Optional(connection.DatabaseName, "databaseName", 128);
        var username = Required(connection.Username, "username", 128);
        return connection with
        {
            ServerName = serverName,
            IpAddress = address.ToString(),
            InstanceName = instance,
            DatabaseName = databaseName,
            Username = username,
            RequireTls = connection.RequireTls ?? true,
        };
    }

    private static IReadOnlyList<FiberNetworkTableDefinition> ValidateTables(
        IReadOnlyList<FiberNetworkTableDefinition> tables)
    {
        if (tables.Count > MaximumTables)
        {
            throw new ArgumentException($"No more than {MaximumTables} SQL Server source tables are allowed.");
        }

        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var normalized = new List<FiberNetworkTableDefinition>(tables.Count);
        foreach (var table in tables)
        {
            var id = Required(table.Id, "id", 80);
            var name = Required(table.Name, "name", 100);
            var schemaName = RequiredIdentifier(table.SchemaName, "schemaName");
            var tableName = RequiredIdentifier(table.TableName, "tableName");
            var type = table.LayerType.Trim().ToLowerInvariant();
            if (type is not ("point" or "cable"))
            {
                throw new ArgumentException("Each source table must be classified as a point or cable table.");
            }
            if (!ids.Add(id) || !names.Add($"{schemaName}.{tableName}"))
            {
                throw new ArgumentException("SQL Server table IDs and schema/table names must be unique.");
            }

            var schemaJson = ValidateSchema(table.SchemaJson, type);
            normalized.Add(table with
            {
                Id = id,
                Name = name,
                SchemaName = schemaName,
                TableName = tableName,
                LayerType = type,
                SchemaJson = schemaJson,
            });
        }
        return normalized;
    }

    private static string ValidateSchema(string value, string tableType)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(value);
        }
        catch (JsonException)
        {
            throw new ArgumentException("schemaJson must contain valid JSON.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("sourceWkid", out var wkidElement)
                || wkidElement.ValueKind != JsonValueKind.Number
                || !wkidElement.TryGetInt32(out var wkid)
                || wkid is < 1 or > 999_999
                || !root.TryGetProperty("fields", out var fields)
                || fields.ValueKind != JsonValueKind.Object)
            {
                throw new ArgumentException("schemaJson must contain a positive sourceWkid and a fields object.");
            }

            var roles = tableType == "point"
                ? new[] { "featureId", "displayName", "pointKind" }
                : new[] { "featureId", "span", "section", "displayName", "measuredLengthM", "class", "status" };
            foreach (var role in roles)
            {
                if (!fields.TryGetProperty(role, out var source)
                    || source.ValueKind != JsonValueKind.String
                    || string.IsNullOrWhiteSpace(source.GetString())
                    || source.GetString()!.Length > 128)
                {
                    throw new ArgumentException($"schemaJson.fields.{role} must name a source column.");
                }
            }

            var geometryMode = root.TryGetProperty("geometryMode", out var modeElement)
                && modeElement.ValueKind == JsonValueKind.String
                ? modeElement.GetString()
                : null;
            if (tableType == "point")
            {
                var validSpatial = (geometryMode is "spatial" or "wkt") && HasSourceField(fields, "geometryColumn");
                var validCoordinates = geometryMode == "coordinates"
                    && HasSourceField(fields, "latitudeColumn")
                    && HasSourceField(fields, "longitudeColumn");
                if (!validSpatial && !validCoordinates)
                {
                    throw new ArgumentException("Point table mappings must use a spatial/WKT geometry column or both latitude and longitude columns.");
                }
            }
            else if (geometryMode is not ("spatial" or "wkt") || !HasSourceField(fields, "geometryColumn"))
            {
                throw new ArgumentException("Cable table mappings must use a spatial/WKT geometry column.");
            }

            ValidateSelectedFields(root);
            if (tableType == "point")
            {
                ValidatePointKindValues(root);
            }
            else
            {
                ValidateCableClassValues(root);
                ValidateCableLengthUnit(root);
                ValidateCableStatusValues(root, fields);
            }
            return root.GetRawText();
        }
    }

    private static void ValidatePointKindValues(JsonElement root)
    {
        if (!root.TryGetProperty("pointKindValues", out var values)
            || values.ValueKind != JsonValueKind.Object
            || !values.EnumerateObject().Any())
        {
            throw new ArgumentException("schemaJson.pointKindValues must map source codes to IFC point kinds.");
        }
        foreach (var pair in values.EnumerateObject())
        {
            if (pair.Name.Length is 0 or > 128
                || pair.Value.ValueKind != JsonValueKind.String
                || pair.Value.GetString() is not ("SPLICE_POINT" or "HANDHOLE"))
            {
                throw new ArgumentException("schemaJson.pointKindValues values must be SPLICE_POINT or HANDHOLE.");
            }
        }
    }

    private static void ValidateCableClassValues(JsonElement root)
    {
        if (!root.TryGetProperty("classValues", out var values)
            || values.ValueKind != JsonValueKind.Object
            || !values.EnumerateObject().Any())
        {
            throw new ArgumentException("schemaJson.classValues must map source codes to AERIAL or BURIED.");
        }
        foreach (var pair in values.EnumerateObject())
        {
            if (pair.Name.Length is 0 or > 128
                || pair.Value.ValueKind != JsonValueKind.String
                || pair.Value.GetString() is not ("AERIAL" or "BURIED"))
            {
                throw new ArgumentException("schemaJson.classValues values must be AERIAL or BURIED.");
            }
        }
    }

    /// <summary>Optional: the status codes that mean "existing" (default 101) and the column marking a cable enabled.</summary>
    private static void ValidateCableStatusValues(JsonElement root, JsonElement fields)
    {
        if (root.TryGetProperty("existingStatusValues", out var values)
            && (values.ValueKind != JsonValueKind.Array
                || values.GetArrayLength() is 0 or > 50
                || values.EnumerateArray().Any(value => value.ValueKind != JsonValueKind.String
                    || value.GetString()!.Trim().Length is 0 or > 128)))
        {
            throw new ArgumentException("schemaJson.existingStatusValues must list 1 to 50 status codes of up to 128 characters.");
        }
        if (fields.TryGetProperty("enabled", out var enabled)
            && (enabled.ValueKind != JsonValueKind.String || enabled.GetString()!.Length > 128))
        {
            throw new ArgumentException("schemaJson.fields.enabled must name a source column.");
        }
    }

    private static void ValidateCableLengthUnit(JsonElement root)
    {
        if (!root.TryGetProperty("measuredLengthUnit", out var unitElement))
        {
            return;
        }
        if (unitElement.ValueKind != JsonValueKind.String
            || unitElement.GetString() is not ("METERS" or "FEET" or "MILES" or "KILOMETERS"))
        {
            throw new ArgumentException("schemaJson.measuredLengthUnit must be METERS, FEET, MILES, or KILOMETERS.");
        }
    }

    private static void ValidateSelectedFields(JsonElement root)
    {
        if (!root.TryGetProperty("selectedFields", out var selected))
        {
            return;
        }
        if (selected.ValueKind != JsonValueKind.Array || selected.GetArrayLength() > MaximumSelectedFields)
        {
            throw new ArgumentException($"schemaJson.selectedFields must be an array of no more than {MaximumSelectedFields} fields.");
        }
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var field in selected.EnumerateArray())
        {
            if (field.ValueKind != JsonValueKind.String)
            {
                throw new ArgumentException("schemaJson.selectedFields entries must be source column names.");
            }
            var fieldName = field.GetString()?.Trim() ?? "";
            if (fieldName.Length is 0 or > 128 || fieldName.Any(char.IsControl) || !names.Add(fieldName))
            {
                throw new ArgumentException("schemaJson.selectedFields must contain unique column names no longer than 128 characters.");
            }
        }
    }

    private static bool HasSourceField(JsonElement fields, string role) =>
        fields.TryGetProperty(role, out var value)
        && value.ValueKind == JsonValueKind.String
        && !string.IsNullOrWhiteSpace(value.GetString())
        && value.GetString()!.Length <= 128;

    private static SqlServerConnectionInfo? DeserializeConnection(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        if (value.Length > MaximumConnectionJsonLength)
        {
            throw new InvalidOperationException("Stored SQL Server connection settings exceed their storage bound.");
        }
        return JsonSerializer.Deserialize<SqlServerConnectionInfo>(value, JsonOptions)
            ?? throw new InvalidOperationException("Stored SQL Server connection settings are invalid.");
    }

    private static IReadOnlyList<FiberNetworkTableDefinition> DeserializeTables(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return [];
        if (value.Length > MaximumTablesJsonLength)
        {
            throw new InvalidOperationException("Stored SQL Server table mappings exceed their storage bound.");
        }
        return JsonSerializer.Deserialize<List<FiberNetworkTableDefinition>>(value, JsonOptions)
            ?? throw new InvalidOperationException("Stored SQL Server table mappings are invalid.");
    }

    private static string RequiredIdentifier(string? value, string field)
    {
        var normalized = Required(value, field, 128);
        if (normalized.Any(char.IsControl))
        {
            throw new ArgumentException($"{field} cannot contain control characters.");
        }
        return normalized;
    }

    private static string Required(string? value, string field, int maximum)
    {
        var normalized = value?.Trim();
        if (string.IsNullOrEmpty(normalized)) throw new ArgumentException($"{field} is required.");
        if (normalized.Length > maximum) throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        return normalized;
    }

    private static string? Optional(string? value, string field, int maximum)
    {
        var normalized = value?.Trim();
        if (string.IsNullOrEmpty(normalized)) return null;
        if (normalized.Length > maximum) throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        if (normalized.Any(char.IsControl)) throw new ArgumentException($"{field} cannot contain control characters.");
        return normalized;
    }

    private static bool IsValidServerName(string value) =>
        value.Length is > 0 and <= 255
        && value.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_');

    private static bool IsDisallowedAddress(IPAddress address)
    {
        if (IPAddress.IsLoopback(address)
            || address.Equals(IPAddress.Any)
            || address.Equals(IPAddress.IPv6Any)
            || address.IsIPv6LinkLocal
            || address.IsIPv6Multicast)
        {
            return true;
        }
        if (address.IsIPv4MappedToIPv6)
        {
            return IsDisallowedAddress(address.MapToIPv4());
        }
        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return bytes[0] == 0
                || bytes[0] >= 224
                || bytes[0] == 169 && bytes[1] == 254;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return (bytes[0] & 0xFF) == 0xFF;
        }
        return true;
    }
}
