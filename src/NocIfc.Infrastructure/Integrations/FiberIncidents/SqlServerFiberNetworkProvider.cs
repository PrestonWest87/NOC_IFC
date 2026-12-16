using System.Data;
using System.Globalization;
using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using Microsoft.Data.SqlClient;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Infrastructure.Integrations.FiberIncidents;

/// <summary>Reads configured splice-point and cable geometry for the ICM map. Route tracing stays disabled until topology is verified.</summary>
public sealed class SqlServerFiberNetworkProvider(IFiberNetworkDatabaseSettingsStore settingsStore) : IFiberNetworkProvider
{
    public const int MaximumLayerFeatures = 10_000;
    private const double UTMScaleFactor = 0.9996;
    private const double UTMFalseEasting = 500_000;
    private const double UTMSemiMajorAxis = 6_378_137;
    private const double UTMFlattening = 1 / 298.257222101;
    private const double UTMCentralMeridianRadians = -93 * Math.PI / 180;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(
        FiberRouteQuery query,
        CancellationToken cancellationToken) =>
        Task.FromResult(FiberNetworkResult<FiberNetworkRoute>.Failed(
            FiberNetworkFailure.Unavailable,
            "fiber_cable_route_topology_not_configured"));

    public async Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(
        FiberNetworkBounds bounds,
        CancellationToken cancellationToken)
    {
        if (!IsValidBounds(bounds))
        {
            return LayerFailure(FiberNetworkFailure.InvalidConfiguration, "invalid_fiber_network_bounds");
        }

        try
        {
            var stored = await settingsStore.GetAsync(cancellationToken);
            if (string.IsNullOrWhiteSpace(stored.ConnectionJson)
                || !stored.PasswordConfigured)
            {
                return LayerFailure(FiberNetworkFailure.Unavailable, "fiber_database_credentials_not_configured");
            }

            var connection = DeserializeConnection(stored.ConnectionJson);
            var password = await settingsStore.GetPasswordForProviderAsync(cancellationToken);
            if (string.IsNullOrEmpty(password))
            {
                return LayerFailure(FiberNetworkFailure.Unavailable, "fiber_database_credentials_not_configured");
            }

            var tables = DeserializeTables(stored.TablesJson);
            var pointTables = tables.Where(table =>
                string.Equals(table.LayerType, "point", StringComparison.OrdinalIgnoreCase)).ToArray();
            var cableTables = tables.Where(table =>
                string.Equals(table.LayerType, "cable", StringComparison.OrdinalIgnoreCase)).ToArray();
            if (pointTables.Length == 0 && cableTables.Length == 0)
            {
                return LayerFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_source_tables_not_configured");
            }

            await using var sqlConnection = new SqlConnection(
                SqlServerReadOnlyMetadataClient.CreateConnectionStringBuilder(connection, password).ConnectionString);
            await sqlConnection.OpenAsync(cancellationToken);

            var features = new List<object>();
            var sourceRevisionParts = new List<string>(pointTables.Length + cableTables.Length);
            foreach (var table in pointTables)
            {
                var mapping = ReadPointMapping(table);
                var spatialType = await GetSpatialColumnTypeAsync(sqlConnection, table, mapping.GeometryColumn, cancellationToken);
                if (spatialType is not ("geometry" or "geography"))
                {
                    return LayerFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_point_shape_column_not_spatial");
                }
                if (spatialType == "geography" && mapping.SourceWkid != 4326)
                {
                    return LayerFailure(FiberNetworkFailure.UnsupportedQuery, "fiber_geography_requires_wkid_4326");
                }

                var remainingLimit = MaximumLayerFeatures - features.Count;
                if (remainingLimit <= 0)
                {
                    return LayerFailure(FiberNetworkFailure.OverLimit, "fiber_network_layer_over_limit");
                }

                var rows = await ReadPointFeaturesAsync(
                    sqlConnection,
                    table,
                    mapping,
                    spatialType,
                    bounds,
                    remainingLimit,
                    cancellationToken);
                if (rows.OverLimit)
                {
                    return LayerFailure(FiberNetworkFailure.OverLimit, "fiber_network_layer_over_limit");
                }
                features.AddRange(rows.Features);
                sourceRevisionParts.Add($"{table.Id}:{rows.SourceRevision}");
            }

            foreach (var table in cableTables)
            {
                var mapping = ReadCableMapping(table);
                var spatialType = await GetSpatialColumnTypeAsync(sqlConnection, table, mapping.GeometryColumn, cancellationToken);
                if (spatialType is not ("geometry" or "geography"))
                {
                    return LayerFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_cable_shape_column_not_spatial");
                }
                if (spatialType == "geography" && mapping.SourceWkid != 4326)
                {
                    return LayerFailure(FiberNetworkFailure.UnsupportedQuery, "fiber_geography_requires_wkid_4326");
                }

                var remainingLimit = MaximumLayerFeatures - features.Count;
                if (remainingLimit <= 0)
                {
                    return LayerFailure(FiberNetworkFailure.OverLimit, "fiber_network_layer_over_limit");
                }

                var rows = await ReadCableFeaturesAsync(
                    sqlConnection,
                    table,
                    mapping,
                    spatialType,
                    bounds,
                    remainingLimit,
                    cancellationToken);
                if (rows.OverLimit)
                {
                    return LayerFailure(FiberNetworkFailure.OverLimit, "fiber_network_layer_over_limit");
                }
                features.AddRange(rows.Features);
                sourceRevisionParts.Add($"{table.Id}:{rows.SourceRevision}");
            }

            var retrievedAt = DateTime.UtcNow;
            var geoJson = JsonSerializer.Serialize(new { type = "FeatureCollection", features });
            return FiberNetworkResult<FiberNetworkLayer>.Success(new FiberNetworkLayer(
                geoJson,
                "sqlserver-fiber-network",
                string.Join(", ", pointTables.Concat(cableTables).Select(table => table.Name)),
                string.Join(";", sourceRevisionParts),
                retrievedAt));
        }
        catch (SqlException exception)
        {
            return LayerFailure(
                exception.Number is 18456 or 18452 ? FiberNetworkFailure.AuthenticationFailed : FiberNetworkFailure.Unavailable,
                $"sqlserver_error_{exception.Number.ToString(CultureInfo.InvariantCulture)}");
        }
        catch (AuthenticationException)
        {
            return LayerFailure(FiberNetworkFailure.Unavailable, "sqlserver_tls_certificate_failed");
        }
        catch (SocketException exception)
        {
            return LayerFailure(FiberNetworkFailure.Unavailable, $"sqlserver_network_{(int)exception.SocketErrorCode}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return LayerFailure(FiberNetworkFailure.Unavailable, "sqlserver_timeout");
        }
        catch (JsonException)
        {
            return LayerFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_database_mapping_invalid");
        }
        catch (InvalidDataException)
        {
            return LayerFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_shape_srid_mismatch");
        }
        catch (NotSupportedException)
        {
            return LayerFailure(FiberNetworkFailure.UnsupportedQuery, "fiber_source_spatial_reference_unsupported");
        }
        catch (ArgumentException)
        {
            return LayerFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_database_mapping_invalid");
        }
        catch (InvalidOperationException)
        {
            return LayerFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_database_mapping_invalid");
        }
    }

    public IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses() => [];

    public static (double Longitude, double Latitude) ToWgs84(double x, double y, int sourceWkid)
    {
        if (sourceWkid == 4326)
        {
            return (x, y);
        }
        if (sourceWkid != 26915)
        {
            throw new NotSupportedException($"Source WKID {sourceWkid} is not supported by the splice map reader.");
        }

        var flattening = UTMFlattening;
        var eccentricitySquared = flattening * (2 - flattening);
        var secondEccentricitySquared = eccentricitySquared / (1 - eccentricitySquared);
        var xFromOrigin = x - UTMFalseEasting;
        var meridionalArc = y / UTMScaleFactor;
        var mu = meridionalArc / (UTMSemiMajorAxis * (1
            - eccentricitySquared / 4
            - 3 * Math.Pow(eccentricitySquared, 2) / 64
            - 5 * Math.Pow(eccentricitySquared, 3) / 256));
        var e1 = (1 - Math.Sqrt(1 - eccentricitySquared)) / (1 + Math.Sqrt(1 - eccentricitySquared));
        var j1 = 3 * e1 / 2 - 27 * Math.Pow(e1, 3) / 32;
        var j2 = 21 * Math.Pow(e1, 2) / 16 - 55 * Math.Pow(e1, 4) / 32;
        var j3 = 151 * Math.Pow(e1, 3) / 96;
        var j4 = 1097 * Math.Pow(e1, 4) / 512;
        var footprintLatitude = mu
            + j1 * Math.Sin(2 * mu)
            + j2 * Math.Sin(4 * mu)
            + j3 * Math.Sin(6 * mu)
            + j4 * Math.Sin(8 * mu);
        var sin = Math.Sin(footprintLatitude);
        var cos = Math.Cos(footprintLatitude);
        var tan = Math.Tan(footprintLatitude);
        var n1 = UTMSemiMajorAxis / Math.Sqrt(1 - eccentricitySquared * sin * sin);
        var t1 = tan * tan;
        var c1 = secondEccentricitySquared * cos * cos;
        var r1 = UTMSemiMajorAxis * (1 - eccentricitySquared)
            / Math.Pow(1 - eccentricitySquared * sin * sin, 1.5);
        var d = xFromOrigin / (n1 * UTMScaleFactor);
        var latitude = footprintLatitude - (n1 * tan / r1)
            * (d * d / 2
                - (5 + 3 * t1 + 10 * c1 - 4 * c1 * c1 - 9 * secondEccentricitySquared) * Math.Pow(d, 4) / 24
                + (61 + 90 * t1 + 298 * c1 + 45 * t1 * t1 - 252 * secondEccentricitySquared - 3 * c1 * c1) * Math.Pow(d, 6) / 720);
        var longitude = UTMCentralMeridianRadians
            + (d
                - (1 + 2 * t1 + c1) * Math.Pow(d, 3) / 6
                + (5 - 2 * c1 + 28 * t1 - 3 * c1 * c1 + 8 * secondEccentricitySquared + 24 * t1 * t1) * Math.Pow(d, 5) / 120) / cos;
        return (longitude * 180 / Math.PI, latitude * 180 / Math.PI);
    }

    private static async Task<(IReadOnlyList<object> Features, bool OverLimit, string SourceRevision)> ReadPointFeaturesAsync(
        SqlConnection connection,
        FiberNetworkTableDefinition table,
        PointMapping mapping,
        string spatialType,
        FiberNetworkBounds bounds,
        int remainingLimit,
        CancellationToken cancellationToken)
    {
        var sourceBounds = ToSourceBounds(bounds, mapping.SourceWkid);
        var boundsWkt = BoundsWkt(sourceBounds);
        var tableIdentifier = $"{QuoteIdentifier(table.SchemaName)}.{QuoteIdentifier(table.TableName)}";
        var geometry = QuoteIdentifier(mapping.GeometryColumn);
        var xExpression = spatialType == "geography" ? $"{geometry}.Long" : $"{geometry}.STX";
        var yExpression = spatialType == "geography" ? $"{geometry}.Lat" : $"{geometry}.STY";
        var sql = $"""
            SELECT TOP (@rowLimit)
                {QuoteIdentifier(mapping.FeatureIdColumn)},
                {QuoteIdentifier(mapping.DisplayNameColumn)},
                {QuoteIdentifier(mapping.PointKindColumn)},
                {xExpression},
                {yExpression},
                {geometry}.STSrid
            FROM {tableIdentifier}
            WHERE {geometry} IS NOT NULL
                AND {geometry}.STIntersects({spatialType}::STGeomFromText(@boundsWkt, @sourceWkid)) = 1
            ORDER BY {QuoteIdentifier(mapping.FeatureIdColumn)};
            """;
        await using var command = new SqlCommand(sql, connection) { CommandTimeout = 10 };
        command.Parameters.Add("@rowLimit", SqlDbType.Int).Value = remainingLimit + 1;
        command.Parameters.Add("@boundsWkt", SqlDbType.NVarChar, -1).Value = boundsWkt;
        command.Parameters.Add("@sourceWkid", SqlDbType.Int).Value = mapping.SourceWkid;

        var features = new List<object>();
        var rowCount = 0;
        await using var reader = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess, cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (++rowCount > remainingLimit)
            {
                return ([], true, "");
            }
            if (reader.IsDBNull(0) || reader.IsDBNull(2) || reader.IsDBNull(3) || reader.IsDBNull(4) || reader.IsDBNull(5))
            {
                continue;
            }

            var id = Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture);
            if (string.IsNullOrWhiteSpace(id)) continue;
            var subtype = Convert.ToString(reader.GetValue(2), CultureInfo.InvariantCulture)?.Trim() ?? "";
            if (!mapping.PointKindValues.TryGetValue(subtype, out var kind)) continue;

            var srid = Convert.ToInt32(reader.GetValue(5), CultureInfo.InvariantCulture);
            if (srid != mapping.SourceWkid)
            {
                throw new InvalidDataException("The configured source WKID does not match the SQL Shape SRID.");
            }
            var x = Convert.ToDouble(reader.GetValue(3), CultureInfo.InvariantCulture);
            var y = Convert.ToDouble(reader.GetValue(4), CultureInfo.InvariantCulture);
            var (longitude, latitude) = ToWgs84(x, y, srid);
            if (!IsValidCoordinate(longitude, latitude)
                || longitude < bounds.West || longitude > bounds.East
                || latitude < bounds.South || latitude > bounds.North)
            {
                continue;
            }

            var displayName = reader.IsDBNull(1)
                ? id
                : Convert.ToString(reader.GetValue(1), CultureInfo.InvariantCulture) ?? id;
            features.Add(new
            {
                type = "Feature",
                id,
                geometry = new { type = "Point", coordinates = new[] { longitude, latitude } },
                properties = new { id, kind, name = displayName },
            });
        }
        return (features, false, DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture));
    }

    private static async Task<(IReadOnlyList<object> Features, bool OverLimit, string SourceRevision)> ReadCableFeaturesAsync(
        SqlConnection connection,
        FiberNetworkTableDefinition table,
        CableMapping mapping,
        string spatialType,
        FiberNetworkBounds bounds,
        int remainingLimit,
        CancellationToken cancellationToken)
    {
        var sourceBounds = ToSourceBounds(bounds, mapping.SourceWkid);
        var boundsWkt = BoundsWkt(sourceBounds);
        var geometry = QuoteIdentifier(mapping.GeometryColumn);
        var spatialConstructor = spatialType == "geography" ? "geography" : "geometry";
        var sql = $"""
            SELECT TOP (@rowLimit)
                {QuoteIdentifier(mapping.FeatureIdColumn)},
                {QuoteIdentifier(mapping.SpanColumn)},
                {QuoteIdentifier(mapping.SectionColumn)},
                {QuoteIdentifier(mapping.DisplayNameColumn)},
                {QuoteIdentifier(mapping.ClassColumn)},
                {QuoteIdentifier(mapping.LengthColumn)},
                {geometry}.STAsBinary(),
                {geometry}.STSrid
            FROM {QuoteIdentifier(table.SchemaName)}.{QuoteIdentifier(table.TableName)}
            WHERE {geometry} IS NOT NULL
                AND {geometry}.STIntersects({spatialConstructor}::STGeomFromText(@boundsWkt, @sourceWkid)) = 1
            ORDER BY {QuoteIdentifier(mapping.FeatureIdColumn)};
            """;
        await using var command = new SqlCommand(sql, connection) { CommandTimeout = 10 };
        command.Parameters.Add("@rowLimit", SqlDbType.Int).Value = remainingLimit + 1;
        command.Parameters.Add("@boundsWkt", SqlDbType.NVarChar, -1).Value = boundsWkt;
        command.Parameters.Add("@sourceWkid", SqlDbType.Int).Value = mapping.SourceWkid;

        var features = new List<object>();
        var rowCount = 0;
        await using var reader = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess, cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (++rowCount > remainingLimit)
            {
                return ([], true, "");
            }
            if (reader.IsDBNull(0) || reader.IsDBNull(6) || reader.IsDBNull(7)) continue;

            var srid = Convert.ToInt32(reader.GetValue(7), CultureInfo.InvariantCulture);
            if (srid != mapping.SourceWkid)
            {
                throw new InvalidDataException("The configured cable WKID does not match the SQL Shape SRID.");
            }

            var id = Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture);
            if (string.IsNullOrWhiteSpace(id)) continue;
            var span = NullableString(reader, 1);
            var section = NullableString(reader, 2);
            var name = NullableString(reader, 3) ?? span ?? id;
            var classCode = NullableString(reader, 4);
            var cableClass = classCode is not null && mapping.ClassValues.TryGetValue(classCode, out var mappedClass)
                ? mappedClass
                : null;
            var measuredLengthM = LengthInMeters(reader, 5, mapping.LengthUnit);
            var geometryJson = ParseLineWkb((byte[])reader.GetValue(6), srid);
            features.Add(new
            {
                type = "Feature",
                id,
                geometry = geometryJson,
                properties = new
                {
                    id,
                    span,
                    section,
                    name,
                    cableClass,
                    classCode,
                    lengthM = measuredLengthM,
                },
            });
        }
        return (features, false, DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture));
    }

    public static object ParseLineWkb(byte[] wkb, int sourceWkid)
    {
        var offset = 0;
        var (geometryType, coordinates) = ReadWkbGeometry(wkb, ref offset, sourceWkid);
        if (offset != wkb.Length)
        {
            throw new InvalidDataException("The SQL Shape contains trailing WKB data.");
        }
        return geometryType switch
        {
            2 => new { type = "LineString", coordinates = coordinates[0] },
            5 => new { type = "MultiLineString", coordinates },
            _ => throw new InvalidDataException("The cable Shape must contain a LineString or MultiLineString."),
        };
    }

    private static (uint Type, List<List<double[]>> Coordinates) ReadWkbGeometry(
        byte[] wkb,
        ref int offset,
        int sourceWkid)
    {
        if (offset >= wkb.Length) throw new InvalidDataException("The SQL Shape WKB is truncated.");
        var byteOrder = wkb[offset++];
        if (byteOrder is not (0 or 1)) throw new InvalidDataException("The SQL Shape WKB has an invalid byte order.");
        var littleEndian = byteOrder == 1;
        var type = ReadUInt32(wkb, ref offset, littleEndian);
        if (type == 2)
        {
            var pointCount = ReadUInt32(wkb, ref offset, littleEndian);
            if (pointCount is < 2 or > 1_000_000) throw new InvalidDataException("The cable Shape has an invalid vertex count.");
            var line = new List<double[]>((int)pointCount);
            for (var index = 0; index < pointCount; index++)
            {
                var (longitude, latitude) = ToWgs84(
                    ReadDouble(wkb, ref offset, littleEndian),
                    ReadDouble(wkb, ref offset, littleEndian),
                    sourceWkid);
                if (!IsValidCoordinate(longitude, latitude))
                {
                    throw new InvalidDataException("The cable Shape has coordinates outside WGS 84 bounds.");
                }
                line.Add([longitude, latitude]);
            }
            return (type, [line]);
        }
        if (type == 5)
        {
            var lineCount = ReadUInt32(wkb, ref offset, littleEndian);
            if (lineCount is < 1 or > 100_000) throw new InvalidDataException("The cable Shape has an invalid part count.");
            var lines = new List<List<double[]>>((int)lineCount);
            for (var index = 0; index < lineCount; index++)
            {
                var (partType, partCoordinates) = ReadWkbGeometry(wkb, ref offset, sourceWkid);
                if (partType != 2 || partCoordinates.Count != 1)
                {
                    throw new InvalidDataException("The cable Shape contains a non-line part.");
                }
                lines.Add(partCoordinates[0]);
            }
            return (type, lines);
        }
        throw new InvalidDataException($"The cable Shape has unsupported WKB geometry type {type}.");
    }

    private static uint ReadUInt32(byte[] data, ref int offset, bool littleEndian)
    {
        if (offset > data.Length - sizeof(uint)) throw new InvalidDataException("The SQL Shape WKB is truncated.");
        var value = littleEndian
            ? BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset, sizeof(uint)))
            : BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset, sizeof(uint)));
        offset += sizeof(uint);
        return value;
    }

    private static double ReadDouble(byte[] data, ref int offset, bool littleEndian)
    {
        if (offset > data.Length - sizeof(double)) throw new InvalidDataException("The SQL Shape WKB is truncated.");
        var bits = littleEndian
            ? BinaryPrimitives.ReadInt64LittleEndian(data.AsSpan(offset, sizeof(double)))
            : BinaryPrimitives.ReadInt64BigEndian(data.AsSpan(offset, sizeof(double)));
        offset += sizeof(double);
        return BitConverter.Int64BitsToDouble(bits);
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

    private static PointMapping ReadPointMapping(FiberNetworkTableDefinition table)
    {
        using var document = JsonDocument.Parse(table.SchemaJson);
        var root = document.RootElement;
        if (!root.TryGetProperty("sourceWkid", out var wkidElement)
            || !wkidElement.TryGetInt32(out var wkid)
            || wkid is not (26915 or 4326)
            || !root.TryGetProperty("geometryMode", out var modeElement)
            || modeElement.GetString() != "spatial"
            || !root.TryGetProperty("fields", out var fields)
            || fields.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("pointKindValues", out var pointKindValuesElement)
            || pointKindValuesElement.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("Point mappings must specify spatial Shape geometry, WKID 26915 or 4326, and point-kind values.");
        }

        var pointKindValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in pointKindValuesElement.EnumerateObject())
        {
            if (pair.Value.ValueKind == JsonValueKind.String && pair.Value.GetString() is { } kind)
            {
                pointKindValues[pair.Name] = kind;
            }
        }
        if (pointKindValues.Count == 0)
        {
            throw new ArgumentException("At least one splice-point or handhole source subtype must be mapped.");
        }

        return new PointMapping(
            wkid,
            RequiredField(fields, "featureId"),
            RequiredField(fields, "displayName"),
            RequiredField(fields, "pointKind"),
            RequiredField(fields, "geometryColumn"),
            pointKindValues);
    }

    private static CableMapping ReadCableMapping(FiberNetworkTableDefinition table)
    {
        using var document = JsonDocument.Parse(table.SchemaJson);
        var root = document.RootElement;
        if (!root.TryGetProperty("sourceWkid", out var wkidElement)
            || !wkidElement.TryGetInt32(out var wkid)
            || wkid is not (26915 or 4326)
            || !root.TryGetProperty("geometryMode", out var modeElement)
            || modeElement.GetString() != "spatial"
            || !root.TryGetProperty("fields", out var fields)
            || fields.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("classValues", out var classValuesElement)
            || classValuesElement.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("Cable mappings must specify spatial Shape geometry, WKID 26915 or 4326, and class values.");
        }

        var classValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in classValuesElement.EnumerateObject())
        {
            if (pair.Value.ValueKind == JsonValueKind.String && pair.Value.GetString() is { } classValue)
            {
                classValues[pair.Name] = classValue;
            }
        }
        if (classValues.Count == 0)
        {
            throw new ArgumentException("At least one cable class source value must be mapped.");
        }

        var lengthUnit = root.TryGetProperty("measuredLengthUnit", out var unitElement)
            && unitElement.ValueKind == JsonValueKind.String
            ? unitElement.GetString() ?? "METERS"
            : "METERS";
        if (lengthUnit is not ("METERS" or "FEET" or "MILES" or "KILOMETERS"))
        {
            throw new ArgumentException("Cable measuredLengthUnit is invalid.");
        }

        return new CableMapping(
            wkid,
            RequiredField(fields, "featureId"),
            RequiredField(fields, "span"),
            RequiredField(fields, "section"),
            RequiredField(fields, "displayName"),
            RequiredField(fields, "measuredLengthM"),
            RequiredField(fields, "class"),
            RequiredField(fields, "geometryColumn"),
            lengthUnit,
            classValues);
    }

    private static string? NullableString(SqlDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal)
            ? null
            : Convert.ToString(reader.GetValue(ordinal), CultureInfo.InvariantCulture);

    private static double? LengthInMeters(SqlDataReader reader, int ordinal, string unit)
    {
        if (reader.IsDBNull(ordinal)
            || !double.TryParse(
                Convert.ToString(reader.GetValue(ordinal), CultureInfo.InvariantCulture),
                NumberStyles.Float,
                CultureInfo.InvariantCulture,
                out var value)
            || !double.IsFinite(value)
            || value <= 0)
        {
            return null;
        }
        return ConvertLengthToMeters(value, unit);
    }

    public static double? ConvertLengthToMeters(double? value, string unit)
    {
        if (value is not { } length || !double.IsFinite(length) || length <= 0)
        {
            return null;
        }
        return unit switch
        {
            "METERS" => length,
            "FEET" => length * 0.3048,
            "MILES" => length * 1609.344,
            "KILOMETERS" => length * 1000,
            _ => throw new ArgumentException("Cable length unit is unsupported."),
        };
    }

    private static string RequiredField(JsonElement fields, string name)
    {
        if (!fields.TryGetProperty(name, out var value)
            || value.ValueKind != JsonValueKind.String
            || string.IsNullOrWhiteSpace(value.GetString()))
        {
            throw new ArgumentException($"Point mapping field '{name}' is missing.");
        }
        return value.GetString()!;
    }

    private static string QuoteIdentifier(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128 || value.Any(char.IsControl))
        {
            throw new ArgumentException("A configured SQL identifier is invalid.");
        }
        return $"[{value.Replace("]", "]]", StringComparison.Ordinal)}]";
    }

    private static (double West, double South, double East, double North) ToSourceBounds(FiberNetworkBounds bounds, int sourceWkid)
    {
        if (sourceWkid == 4326)
        {
            return (bounds.West, bounds.South, bounds.East, bounds.North);
        }
        if (sourceWkid != 26915)
        {
            throw new NotSupportedException($"Source WKID {sourceWkid} is not supported.");
        }

        var samples = new List<(double X, double Y)>();
        const int boundarySamples = 8;
        for (var index = 0; index <= boundarySamples; index++)
        {
            var fraction = index / (double)boundarySamples;
            var longitude = bounds.West + ((bounds.East - bounds.West) * fraction);
            var latitude = bounds.South + ((bounds.North - bounds.South) * fraction);
            samples.Add(ToUtm15N(longitude, bounds.South));
            samples.Add(ToUtm15N(longitude, bounds.North));
            samples.Add(ToUtm15N(bounds.West, latitude));
            samples.Add(ToUtm15N(bounds.East, latitude));
        }
        return (
            samples.Min(point => point.X) - 25,
            samples.Min(point => point.Y) - 25,
            samples.Max(point => point.X) + 25,
            samples.Max(point => point.Y) + 25);
    }

    private static string BoundsWkt((double West, double South, double East, double North) bounds)
    {
        static string Number(double value) => value.ToString("R", CultureInfo.InvariantCulture);
        return $"POLYGON(({Number(bounds.West)} {Number(bounds.South)},{Number(bounds.East)} {Number(bounds.South)},{Number(bounds.East)} {Number(bounds.North)},{Number(bounds.West)} {Number(bounds.North)},{Number(bounds.West)} {Number(bounds.South)}))";
    }

    private static (double X, double Y) ToUtm15N(double longitude, double latitude)
    {
        var flattening = UTMFlattening;
        var eccentricitySquared = flattening * (2 - flattening);
        var secondEccentricitySquared = eccentricitySquared / (1 - eccentricitySquared);
        var latitudeRadians = latitude * Math.PI / 180;
        var longitudeRadians = longitude * Math.PI / 180;
        var sin = Math.Sin(latitudeRadians);
        var cos = Math.Cos(latitudeRadians);
        var tan = Math.Tan(latitudeRadians);
        var n = UTMSemiMajorAxis / Math.Sqrt(1 - eccentricitySquared * sin * sin);
        var t = tan * tan;
        var c = secondEccentricitySquared * cos * cos;
        var a = cos * (longitudeRadians - UTMCentralMeridianRadians);
        var e4 = eccentricitySquared * eccentricitySquared;
        var e6 = e4 * eccentricitySquared;
        var meridionalArc = UTMSemiMajorAxis
            * ((1 - eccentricitySquared / 4 - 3 * e4 / 64 - 5 * e6 / 256) * latitudeRadians
                - (3 * eccentricitySquared / 8 + 3 * e4 / 32 + 45 * e6 / 1024) * Math.Sin(2 * latitudeRadians)
                + (15 * e4 / 256 + 45 * e6 / 1024) * Math.Sin(4 * latitudeRadians)
                - 35 * e6 / 3072 * Math.Sin(6 * latitudeRadians));
        var easting = UTMFalseEasting + UTMScaleFactor * n
            * (a + (1 - t + c) * Math.Pow(a, 3) / 6
                + (5 - 18 * t + t * t + 72 * c - 58 * secondEccentricitySquared) * Math.Pow(a, 5) / 120);
        var northing = UTMScaleFactor * (meridionalArc + n * tan
            * (a * a / 2
                + (5 - t + 9 * c + 4 * c * c) * Math.Pow(a, 4) / 24
                + (61 - 58 * t + t * t + 600 * c - 330 * secondEccentricitySquared) * Math.Pow(a, 6) / 720));
        return (easting, northing);
    }

    private static bool IsValidBounds(FiberNetworkBounds bounds) =>
        double.IsFinite(bounds.West) && double.IsFinite(bounds.South)
        && double.IsFinite(bounds.East) && double.IsFinite(bounds.North)
        && bounds.West >= -180 && bounds.East <= 180
        && bounds.South >= -90 && bounds.North <= 90
        && bounds.West < bounds.East && bounds.South < bounds.North;

    private static bool IsValidCoordinate(double longitude, double latitude) =>
        double.IsFinite(longitude) && double.IsFinite(latitude)
        && longitude is >= -180 and <= 180 && latitude is >= -90 and <= 90;

    private static SqlServerConnectionInfo DeserializeConnection(string json) =>
        JsonSerializer.Deserialize<SqlServerConnectionInfo>(json, JsonOptions)
        ?? throw new InvalidOperationException("Stored SQL Server connection is invalid.");

    private static IReadOnlyList<FiberNetworkTableDefinition> DeserializeTables(string? json) =>
        string.IsNullOrWhiteSpace(json)
            ? []
            : JsonSerializer.Deserialize<List<FiberNetworkTableDefinition>>(json, JsonOptions)
                ?? throw new InvalidOperationException("Stored SQL Server table mappings are invalid.");

    private static FiberNetworkResult<FiberNetworkLayer> LayerFailure(FiberNetworkFailure failure, string code) =>
        FiberNetworkResult<FiberNetworkLayer>.Failed(failure, code);

    private sealed record PointMapping(
        int SourceWkid,
        string FeatureIdColumn,
        string DisplayNameColumn,
        string PointKindColumn,
        string GeometryColumn,
        IReadOnlyDictionary<string, string> PointKindValues);

    private sealed record CableMapping(
        int SourceWkid,
        string FeatureIdColumn,
        string SpanColumn,
        string SectionColumn,
        string DisplayNameColumn,
        string LengthColumn,
        string ClassColumn,
        string GeometryColumn,
        string LengthUnit,
        IReadOnlyDictionary<string, string> ClassValues);
}
