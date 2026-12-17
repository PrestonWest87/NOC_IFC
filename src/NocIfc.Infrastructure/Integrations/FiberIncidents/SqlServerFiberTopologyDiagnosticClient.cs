using System.Data;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using Microsoft.Data.SqlClient;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Infrastructure.Integrations.FiberIncidents;

/// <summary>Checks exact cable Shape endpoint matches to splice Shape points using a bounded, read-only query.</summary>
public sealed class SqlServerFiberTopologyDiagnosticClient : ISqlServerFiberTopologyDiagnosticClient
{
    public const int MaximumCableRows = 500;
    public const int MaximumExamples = 50;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public async Task<SqlServerTopologyDiagnosticResult> DiagnoseAsync(
        SqlServerConnectionInfo connection,
        string password,
        FiberNetworkTableDefinition pointTable,
        FiberNetworkTableDefinition cableTable,
        CancellationToken cancellationToken)
    {
        var stage = "reading saved mappings";
        try
        {
            var point = ReadTableMapping(pointTable, "point");
            var cable = ReadTableMapping(cableTable, "cable");
            if (point.SourceWkid != cable.SourceWkid)
            {
                return Failure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration,
                    message: "Point and cable Shape mappings use different WKID values.");
            }

            await using var sqlConnection = new SqlConnection(
                SqlServerReadOnlyMetadataClient.CreateConnectionStringBuilder(connection, password).ConnectionString);
            stage = "opening SQL Server connection";
            await sqlConnection.OpenAsync(cancellationToken);

            stage = "checking Shape column metadata";
            var pointShapeType = await GetSpatialColumnTypeAsync(sqlConnection, pointTable, point.GeometryColumn, cancellationToken);
            var cableShapeType = await GetSpatialColumnTypeAsync(sqlConnection, cableTable, cable.GeometryColumn, cancellationToken);
            if (pointShapeType is not ("geometry" or "geography"))
            {
                return Failure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration,
                    message: "The mapped point Shape column was not visible as SQL Server geometry/geography. Check the selected catalog, table name, and metadata permissions.");
            }
            if (cableShapeType is not ("geometry" or "geography"))
            {
                return Failure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration,
                    message: "The mapped cable Shape column was not visible as SQL Server geometry/geography. Check the selected catalog, table name, and metadata permissions.");
            }
            if (pointShapeType != cableShapeType)
            {
                return Failure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration,
                    message: "Point and cable Shape columns use different SQL spatial types.");
            }

            await using var command = new SqlCommand(
                BuildDiagnosticSql(pointTable, cableTable, pointShapeType),
                sqlConnection)
            {
                CommandTimeout = 20,
            };
            command.Parameters.Add("@cableLimit", SqlDbType.Int).Value = MaximumCableRows + 1;

            stage = "matching cable endpoints to splice points";
            var cableIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var endpointPointIds = new Dictionary<(string CableId, string Endpoint), HashSet<string>>();
            var examples = new List<SqlServerTopologyEndpointMatch>(MaximumExamples);
            var truncated = false;
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                var cableId = NullableString(reader, 0);
                if (string.IsNullOrWhiteSpace(cableId)) continue;
                if (!cableIds.Contains(cableId) && cableIds.Count >= MaximumCableRows)
                {
                    truncated = true;
                    break;
                }
                cableIds.Add(cableId);

                var endpoint = NullableString(reader, 3) ?? "";
                var key = (cableId, endpoint);
                if (!endpointPointIds.TryGetValue(key, out var pointIds))
                {
                    pointIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    endpointPointIds.Add(key, pointIds);
                }

                var pointId = NullableString(reader, 4);
                if (!string.IsNullOrWhiteSpace(pointId)) pointIds.Add(pointId);
                if (examples.Count < MaximumExamples)
                {
                    examples.Add(new SqlServerTopologyEndpointMatch(
                        cableId,
                        NullableString(reader, 1),
                        NullableString(reader, 2),
                        endpoint,
                        pointId,
                        NullableString(reader, 5),
                        NullableString(reader, 6)));
                }
            }

            var startEndpoints = endpointPointIds.Where(pair => pair.Key.Endpoint == "START").ToArray();
            var endEndpoints = endpointPointIds.Where(pair => pair.Key.Endpoint == "END").ToArray();
            var startMatches = startEndpoints.Count(pair => pair.Value.Count > 0);
            var endMatches = endEndpoints.Count(pair => pair.Value.Count > 0);
            var ambiguous = endpointPointIds.Count(pair => pair.Value.Count > 1);
            return new SqlServerTopologyDiagnosticResult(
                SqlServerTopologyDiagnosticStatus.Available,
                cableIds.Count,
                startMatches,
                startEndpoints.Length - startMatches,
                endMatches,
                endEndpoints.Length - endMatches,
                ambiguous,
                truncated,
                examples);
        }
        catch (SqlException exception)
        {
            var status = exception.Number is 18456 or 18452
                ? SqlServerTopologyDiagnosticStatus.AuthenticationFailed
                : SqlServerTopologyDiagnosticStatus.Unavailable;
            var message = exception.Number switch
            {
                -2 => "The topology query timed out. The diagnostic is limited to 500 cable rows; check the SQL spatial index or server load.",
                207 or 208 => "A configured table or column name was not found. Re-run Discover columns and verify the saved mappings.",
                229 => "The read-only SQL login lacks SELECT permission on the configured point or cable table.",
                18456 or 18452 => "SQL Server rejected the configured login.",
                _ => "SQL Server rejected the topology query. Check the saved table mappings and read-only login permissions.",
            };
            return Failure(status, exception.Number, message);
        }
        catch (AuthenticationException)
        {
            return Failure(SqlServerTopologyDiagnosticStatus.Unavailable,
                message: "TLS certificate validation failed for the SQL Server connection.");
        }
        catch (SocketException)
        {
            return Failure(SqlServerTopologyDiagnosticStatus.Unavailable,
                message: "The API could not reach SQL Server over the configured TCP connection.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Failure(SqlServerTopologyDiagnosticStatus.Unavailable,
                message: "The SQL Server topology query timed out.");
        }
        catch (JsonException)
        {
            return Failure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration,
                message: "The saved topology mapping JSON is invalid.");
        }
        catch (ArgumentException exception)
        {
            return Failure(SqlServerTopologyDiagnosticStatus.InvalidConfiguration, message: exception.Message);
        }
        catch (InvalidOperationException)
        {
            var status = stage == "reading saved mappings"
                ? SqlServerTopologyDiagnosticStatus.InvalidConfiguration
                : SqlServerTopologyDiagnosticStatus.Unavailable;
            var message = stage == "reading saved mappings"
                ? "A saved point/cable mapping could not be read. Reopen table settings, rediscover columns, and save the mappings again."
                : $"The diagnostic failed while {stage}. Check the SQL connection and read-only table permissions.";
            return Failure(status, message: message);
        }
    }

    public static string BuildDiagnosticSql(
        FiberNetworkTableDefinition pointTable,
        FiberNetworkTableDefinition cableTable,
        string pointShapeType = "geometry")
    {
        var point = ReadTableMapping(pointTable, "point");
        var cable = ReadTableMapping(cableTable, "cable");
        if (pointShapeType is not ("geometry" or "geography"))
        {
            throw new ArgumentException("The point Shape column must use SQL Server geometry or geography.");
        }

        var pointSource = $"{QuoteIdentifier(pointTable.SchemaName)}.{QuoteIdentifier(pointTable.TableName)}";
        var cableSource = $"{QuoteIdentifier(cableTable.SchemaName)}.{QuoteIdentifier(cableTable.TableName)}";
        var pointShape = QuoteIdentifier(point.GeometryColumn);
        var cableShape = QuoteIdentifier(cable.GeometryColumn);
        var xProperty = pointShapeType == "geography" ? "Long" : "STX";
        var yProperty = pointShapeType == "geography" ? "Lat" : "STY";
        return $"""
            WITH CableRows AS (
                SELECT TOP (@cableLimit)
                    c.{QuoteIdentifier(cable.FeatureIdColumn)} AS CableId,
                    c.{QuoteIdentifier(cable.SpanColumn!)} AS SpanNumber,
                    c.{QuoteIdentifier(cable.SectionColumn!)} AS SectionId,
                    c.{cableShape}.STGeometryN(1).STStartPoint().{xProperty} AS StartX,
                    c.{cableShape}.STGeometryN(1).STStartPoint().{yProperty} AS StartY,
                    c.{cableShape}.STGeometryN(c.{cableShape}.STNumGeometries()).STEndPoint().{xProperty} AS EndX,
                    c.{cableShape}.STGeometryN(c.{cableShape}.STNumGeometries()).STEndPoint().{yProperty} AS EndY,
                    c.{cableShape}.STSrid AS ShapeSrid
                FROM {cableSource} AS c
                WHERE c.{cableShape} IS NOT NULL AND c.{cableShape}.STIsEmpty() = 0
                    AND TRY_CONVERT(int, c.{QuoteIdentifier(cable.StatusColumn!)}) = 101
                ORDER BY c.{QuoteIdentifier(cable.FeatureIdColumn)}
            ),
            Endpoints AS (
                SELECT CableId, SpanNumber, SectionId, N'START' AS Endpoint, StartX AS X, StartY AS Y, ShapeSrid
                FROM CableRows
                WHERE StartX IS NOT NULL AND StartY IS NOT NULL
                UNION ALL
                SELECT CableId, SpanNumber, SectionId, N'END' AS Endpoint, EndX AS X, EndY AS Y, ShapeSrid
                FROM CableRows
                WHERE EndX IS NOT NULL AND EndY IS NOT NULL
            )
            SELECT e.CableId, e.SpanNumber, e.SectionId, e.Endpoint,
                p.PointId, p.PointName, p.PointKindCode
            FROM Endpoints AS e
            OUTER APPLY (
                SELECT TOP (2)
                    p.{QuoteIdentifier(point.FeatureIdColumn)} AS PointId,
                    p.{QuoteIdentifier(point.DisplayNameColumn)} AS PointName,
                    p.{QuoteIdentifier(point.PointKindColumn)} AS PointKindCode
                FROM {pointSource} AS p
                WHERE p.{pointShape}.{xProperty} = e.X
                    AND p.{pointShape}.{yProperty} = e.Y
                    AND p.{pointShape}.STSrid = e.ShapeSrid
                    AND TRY_CONVERT(int, p.{QuoteIdentifier(point.PointKindColumn)}) IN (1, 6)
                ORDER BY p.{QuoteIdentifier(point.FeatureIdColumn)}
            ) AS p
            ORDER BY e.CableId, e.Endpoint, p.PointId;
            """;
    }

    private static async Task<string?> GetSpatialColumnTypeAsync(
        SqlConnection connection,
        FiberNetworkTableDefinition table,
        string columnName,
        CancellationToken cancellationToken)
    {
        const string sql = """
            SELECT TOP (1) DATA_TYPE
            FROM INFORMATION_SCHEMA.COLUMNS
            WHERE TABLE_SCHEMA = @schemaName AND TABLE_NAME = @tableName AND COLUMN_NAME = @columnName;
            """;
        await using var command = new SqlCommand(sql, connection) { CommandTimeout = 10 };
        command.Parameters.Add("@schemaName", SqlDbType.NVarChar, 128).Value = table.SchemaName;
        command.Parameters.Add("@tableName", SqlDbType.NVarChar, 128).Value = table.TableName;
        command.Parameters.Add("@columnName", SqlDbType.NVarChar, 128).Value = columnName;
        var result = await command.ExecuteScalarAsync(cancellationToken);
        return result is null or DBNull ? null : Convert.ToString(result, CultureInfo.InvariantCulture)?.ToLowerInvariant();
    }

    private static TopologyTableMapping ReadTableMapping(FiberNetworkTableDefinition table, string layerType)
    {
        using var document = JsonDocument.Parse(table.SchemaJson);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("sourceWkid", out var wkidElement)
            || !wkidElement.TryGetInt32(out var wkid)
            || wkid is not (26915 or 4326)
            || !root.TryGetProperty("geometryMode", out var geometryMode)
            || geometryMode.ValueKind != JsonValueKind.String
            || geometryMode.GetString() != "spatial"
            || !root.TryGetProperty("fields", out var fields)
            || fields.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("Topology diagnostics require spatial point/cable mappings with WKID 26915 or 4326.");
        }

        return layerType == "point"
            ? new TopologyTableMapping(
                wkid,
                RequiredField(fields, "featureId"),
                RequiredField(fields, "displayName"),
                RequiredField(fields, "pointKind"),
                RequiredField(fields, "geometryColumn"),
                null,
                null,
                null)
            : new TopologyTableMapping(
                wkid,
                RequiredField(fields, "featureId"),
                RequiredField(fields, "displayName"),
                RequiredField(fields, "class"),
                RequiredField(fields, "geometryColumn"),
                RequiredField(fields, "span"),
                RequiredField(fields, "section"),
                OptionalField(fields, "status", "status"));
    }

    private static string RequiredField(JsonElement fields, string key)
    {
        if (!fields.TryGetProperty(key, out var value)
            || value.ValueKind != JsonValueKind.String
            || string.IsNullOrWhiteSpace(value.GetString()))
        {
            throw new ArgumentException($"Topology diagnostic mapping field '{key}' is missing.");
        }
        return value.GetString()!;
    }

    private static string OptionalField(JsonElement fields, string key, string fallback) =>
        fields.TryGetProperty(key, out var value)
        && value.ValueKind == JsonValueKind.String
        && !string.IsNullOrWhiteSpace(value.GetString())
            ? value.GetString()!
            : fallback;

    private static string QuoteIdentifier(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128 || value.Any(char.IsControl))
        {
            throw new ArgumentException("A configured SQL identifier is invalid.");
        }
        return $"[{value.Replace("]", "]]", StringComparison.Ordinal)}]";
    }

    private static string? NullableString(SqlDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal)
            ? null
            : Convert.ToString(reader.GetValue(ordinal), CultureInfo.InvariantCulture);

    private static SqlServerTopologyDiagnosticResult Failure(
        SqlServerTopologyDiagnosticStatus status,
        int? providerErrorNumber = null,
        string? message = null) =>
        new(status, 0, 0, 0, 0, 0, 0, false, [], providerErrorNumber, message);

    private sealed record TopologyTableMapping(
        int SourceWkid,
        string FeatureIdColumn,
        string DisplayNameColumn,
        string PointKindColumn,
        string GeometryColumn,
        string? SpanColumn,
        string? SectionColumn,
        string? StatusColumn);
}
