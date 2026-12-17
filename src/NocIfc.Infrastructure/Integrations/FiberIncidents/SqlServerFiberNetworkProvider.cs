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

/// <summary>Reads configured fiber geometry and traces routes over a verified SQL Server cable topology.</summary>
public sealed class SqlServerFiberNetworkProvider(IFiberNetworkDatabaseSettingsStore settingsStore) : IFiberNetworkProvider
{
    public const int MaximumLayerFeatures = 10_000;
    public const int MaximumRouteCableRows = 20_000;
    public const int MaximumRoutePointRows = 20_000;
    private const double UTMScaleFactor = 0.9996;
    private const double UTMFalseEasting = 500_000;
    private const double UTMSemiMajorAxis = 6_378_137;
    private const double UTMFlattening = 1 / 298.257222101;
    private const double UTMCentralMeridianRadians = -93 * Math.PI / 180;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(
        FiberRouteQuery query,
        CancellationToken cancellationToken) => TraceRouteCoreAsync(query, cancellationToken);

    private async Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteCoreAsync(
        FiberRouteQuery query,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(query.StartSpliceId) || string.IsNullOrWhiteSpace(query.EndSpliceId))
        {
            return RouteFailure(FiberNetworkFailure.InvalidRoute, "fiber_route_splice_id_required");
        }

        try
        {
            var stored = await settingsStore.GetAsync(cancellationToken);
            if (string.IsNullOrWhiteSpace(stored.ConnectionJson) || !stored.PasswordConfigured)
            {
                return RouteFailure(FiberNetworkFailure.Unavailable, "fiber_database_credentials_not_configured");
            }
            var connection = DeserializeConnection(stored.ConnectionJson);
            var password = await settingsStore.GetPasswordForProviderAsync(cancellationToken);
            if (string.IsNullOrEmpty(password))
            {
                return RouteFailure(FiberNetworkFailure.Unavailable, "fiber_database_credentials_not_configured");
            }

            var tables = DeserializeTables(stored.TablesJson);
            var pointTables = tables.Where(table => string.Equals(table.LayerType, "point", StringComparison.OrdinalIgnoreCase)).ToArray();
            var cableTables = tables.Where(table => string.Equals(table.LayerType, "cable", StringComparison.OrdinalIgnoreCase)).ToArray();
            if (pointTables.Length != 1 || cableTables.Length != 1)
            {
                return RouteFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_point_and_cable_tables_required");
            }

            var pointTable = pointTables[0];
            var cableTable = cableTables[0];
            var pointMapping = ReadPointMapping(pointTable);
            var cableMapping = ReadCableMapping(cableTable);
            if (pointMapping.SourceWkid != cableMapping.SourceWkid)
            {
                return RouteFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_point_cable_wkid_mismatch");
            }

            await using var sqlConnection = new SqlConnection(
                SqlServerReadOnlyMetadataClient.CreateConnectionStringBuilder(connection, password).ConnectionString);
            await sqlConnection.OpenAsync(cancellationToken);
            var pointShapeType = await GetSpatialColumnTypeAsync(sqlConnection, pointTable, pointMapping.GeometryColumn, cancellationToken);
            var cableShapeType = await GetSpatialColumnTypeAsync(sqlConnection, cableTable, cableMapping.GeometryColumn, cancellationToken);
            if (pointShapeType is not ("geometry" or "geography")
                || cableShapeType is not ("geometry" or "geography")
                || pointShapeType != cableShapeType)
            {
                return RouteFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_point_cable_shape_type_invalid");
            }
            if (pointShapeType == "geography" && pointMapping.SourceWkid != 4326)
            {
                return RouteFailure(FiberNetworkFailure.UnsupportedQuery, "fiber_geography_requires_wkid_4326");
            }

            var points = await ReadRoutePointsAsync(sqlConnection, pointTable, pointMapping, pointShapeType, cancellationToken);
            if (points.OverLimit)
            {
                return RouteFailure(FiberNetworkFailure.OverLimit, "fiber_route_point_limit_exceeded");
            }
            var start = ResolveRoutePoint(points.Points, query.StartSpliceId);
            var end = ResolveRoutePoint(points.Points, query.EndSpliceId);
            if (start.Failure != FiberNetworkFailure.None)
            {
                return RouteFailure(start.Failure, EndpointFailureCode("start", start.ErrorCode));
            }
            if (end.Failure != FiberNetworkFailure.None)
            {
                return RouteFailure(end.Failure, EndpointFailureCode("end", end.ErrorCode));
            }
            if (start.Point!.SourceCoordinate == end.Point!.SourceCoordinate)
            {
                return RouteFailure(FiberNetworkFailure.InvalidRoute, "fiber_route_endpoints_are_identical");
            }

            var cables = await ReadRouteCablesAsync(sqlConnection, cableTable, cableMapping, cancellationToken);
            if (cables.OverLimit)
            {
                return RouteFailure(FiberNetworkFailure.OverLimit, "fiber_route_cable_limit_exceeded");
            }
            var path = FindUniqueRouteFromPoints(cables.Cables, start.Point, end.Point);
            if (path.Failure != FiberNetworkFailure.None)
            {
                return RouteFailure(path.Failure, path.ErrorCode!);
            }

            var traversals = path.Traversals!;
            var spans = new List<FiberNetworkSpan>(traversals.Count);
            for (var index = 0; index < traversals.Count; index++)
            {
                var traversal = traversals[index];
                var fromNodeId = index == 0 ? query.StartSpliceId : CoordinateNodeId(traversal.From);
                var toNodeId = index == traversals.Count - 1 ? query.EndSpliceId : CoordinateNodeId(traversal.To);
                spans.Add(new FiberNetworkSpan(
                    traversal.Cable.Id,
                    traversal.Cable.Name,
                    index + 1,
                    fromNodeId,
                    toNodeId,
                    BuildRouteGeometryJson(traversal),
                    traversal.Cable.LengthM));
            }

            var routePoints = BuildRoutePoints(traversals, start.Point, end.Point, points.Points);
            if (routePoints.Failure != FiberNetworkFailure.None)
            {
                return RouteFailure(routePoints.Failure, routePoints.ErrorCode!);
            }
            var totalLength = spans.All(span => span.MeasuredLengthM is > 0)
                ? spans.Sum(span => span.MeasuredLengthM!.Value)
                : (double?)null;
            var retrievedAt = DateTime.UtcNow;
            return FiberNetworkResult<FiberNetworkRoute>.Success(new FiberNetworkRoute(
                query.StartSpliceId,
                query.EndSpliceId,
                retrievedAt,
                cableTable.Id,
                cableTable.Name,
                $"sqlserver:{cableTable.Id}:{retrievedAt:O}",
                totalLength,
                spans,
                routePoints.Points!));
        }
        catch (SqlException exception)
        {
            return RouteFailure(
                exception.Number is 18456 or 18452 ? FiberNetworkFailure.AuthenticationFailed : FiberNetworkFailure.Unavailable,
                $"sqlserver_error_{exception.Number.ToString(CultureInfo.InvariantCulture)}");
        }
        catch (AuthenticationException)
        {
            return RouteFailure(FiberNetworkFailure.Unavailable, "sqlserver_tls_certificate_failed");
        }
        catch (SocketException exception)
        {
            return RouteFailure(FiberNetworkFailure.Unavailable, $"sqlserver_network_{(int)exception.SocketErrorCode}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return RouteFailure(FiberNetworkFailure.Unavailable, "sqlserver_timeout");
        }
        catch (JsonException)
        {
            return RouteFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_database_mapping_invalid");
        }
        catch (InvalidDataException)
        {
            return RouteFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_shape_srid_or_geometry_invalid");
        }
        catch (NotSupportedException)
        {
            return RouteFailure(FiberNetworkFailure.UnsupportedQuery, "fiber_source_spatial_reference_unsupported");
        }
        catch (ArgumentException)
        {
            return RouteFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_database_mapping_invalid");
        }
        catch (InvalidOperationException)
        {
            return RouteFailure(FiberNetworkFailure.InvalidConfiguration, "fiber_database_mapping_invalid");
        }
    }

    private static async Task<(IReadOnlyList<RoutePointData> Points, bool OverLimit)> ReadRoutePointsAsync(
        SqlConnection connection,
        FiberNetworkTableDefinition table,
        PointMapping mapping,
        string spatialType,
        CancellationToken cancellationToken)
    {
        var sql = BuildRoutePointSql(table, mapping, spatialType);
        await using var command = new SqlCommand(sql, connection) { CommandTimeout = 10 };
        command.Parameters.Add("@rowLimit", SqlDbType.Int).Value = MaximumRoutePointRows + 1;

        var points = new List<RoutePointData>();
        var rowCount = 0;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (++rowCount > MaximumRoutePointRows)
            {
                return ([], true);
            }
            if (reader.IsDBNull(0) || reader.IsDBNull(2) || reader.IsDBNull(3) || reader.IsDBNull(4) || reader.IsDBNull(5))
            {
                continue;
            }

            var id = Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture)?.Trim();
            if (string.IsNullOrWhiteSpace(id) || id.Length > 128)
            {
                continue;
            }
            var subtypeCode = Convert.ToInt32(reader.GetValue(2), CultureInfo.InvariantCulture);
            var kind = subtypeCode switch
            {
                1 => "SPLICE_POINT",
                6 => "HANDHOLE",
                _ => null,
            };
            if (kind is null)
            {
                continue;
            }

            var srid = Convert.ToInt32(reader.GetValue(5), CultureInfo.InvariantCulture);
            if (srid != mapping.SourceWkid)
            {
                throw new InvalidDataException("The configured point WKID does not match the SQL Shape SRID.");
            }
            var sourceX = Convert.ToDouble(reader.GetValue(3), CultureInfo.InvariantCulture);
            var sourceY = Convert.ToDouble(reader.GetValue(4), CultureInfo.InvariantCulture);
            var (longitude, latitude) = ToWgs84(sourceX, sourceY, srid);
            if (!IsValidCoordinate(longitude, latitude))
            {
                continue;
            }

            var name = NullableString(reader, 1)?.Trim();
            if (string.IsNullOrWhiteSpace(name)) name = id;
            if (name.Length > 255) name = name[..255];
            points.Add(new RoutePointData(
                id,
                kind,
                name,
                new RouteCoordinate(sourceX, sourceY),
                new GeographicCoordinate(longitude, latitude)));
        }
        return (points, false);
    }

    internal static string BuildRoutePointSql(
        FiberNetworkTableDefinition table,
        PointMapping mapping,
        string spatialType)
    {
        if (spatialType is not ("geometry" or "geography"))
        {
            throw new ArgumentException("The point Shape column must use SQL Server geometry or geography.", nameof(spatialType));
        }

        var source = $"{QuoteIdentifier(table.SchemaName)}.{QuoteIdentifier(table.TableName)}";
        var geometry = $"p.{QuoteIdentifier(mapping.GeometryColumn)}";
        var featureId = $"p.{QuoteIdentifier(mapping.FeatureIdColumn)}";
        var displayName = $"p.{QuoteIdentifier(mapping.DisplayNameColumn)}";
        var subtype = $"TRY_CONVERT(int, p.{QuoteIdentifier(mapping.PointKindColumn)})";
        var x = spatialType == "geography" ? $"{geometry}.Long" : $"{geometry}.STX";
        var y = spatialType == "geography" ? $"{geometry}.Lat" : $"{geometry}.STY";
        return $"""
            SELECT TOP (@rowLimit)
                {featureId},
                {displayName},
                {subtype},
                {x},
                {y},
                {geometry}.STSrid
            FROM {source} AS p
            WHERE {geometry} IS NOT NULL
                AND {geometry}.STIsEmpty() = 0
                AND {geometry}.STGeometryType() = 'Point'
                AND {subtype} IN (1, 6)
            ORDER BY {featureId};
            """;
    }

    private static async Task<(IReadOnlyList<RouteCable> Cables, bool OverLimit)> ReadRouteCablesAsync(
        SqlConnection connection,
        FiberNetworkTableDefinition table,
        CableMapping mapping,
        CancellationToken cancellationToken)
    {
        var sql = BuildRouteCableSql(table, mapping);
        await using var command = new SqlCommand(sql, connection) { CommandTimeout = 10 };
        command.Parameters.Add("@rowLimit", SqlDbType.Int).Value = MaximumRouteCableRows + 1;

        var cables = new List<RouteCable>();
        var identifiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rowCount = 0;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (++rowCount > MaximumRouteCableRows)
            {
                return ([], true);
            }
            if (reader.IsDBNull(0) || reader.IsDBNull(4) || reader.IsDBNull(5))
            {
                continue;
            }

            var id = Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture)?.Trim();
            if (string.IsNullOrWhiteSpace(id) || id.Length > 128)
            {
                throw new InvalidDataException("A cable feature id is empty or longer than 128 characters.");
            }
            var span = NullableString(reader, 1)?.Trim();
            var displayName = NullableString(reader, 2)?.Trim();
            var name = !string.IsNullOrWhiteSpace(displayName) ? displayName : span ?? id;
            if (name.Length > 255) name = name[..255];

            var srid = Convert.ToInt32(reader.GetValue(5), CultureInfo.InvariantCulture);
            if (srid != mapping.SourceWkid)
            {
                throw new InvalidDataException("The configured cable WKID does not match the SQL Shape SRID.");
            }
            var wkb = (byte[])reader.GetValue(4);
            var (geometryType, parts, sourceParts) = ParseRouteWkb(wkb, srid);
            if (geometryType is not (2 or 5) || parts.Count == 0 || sourceParts.Count != parts.Count)
            {
                throw new InvalidDataException("The cable Shape contains invalid line geometry data.");
            }

            var measuredLength = parts.Count == 1 ? LengthInMeters(reader, 3, mapping.LengthUnit) : null;
            for (var index = 0; index < parts.Count; index++)
            {
                var coordinates = parts[index];
                var sourceCoordinates = sourceParts[index];
                if (coordinates.Count < 2 || sourceCoordinates.Count != coordinates.Count) continue;
                var routeId = parts.Count == 1 ? id : $"{id}:part:{index + 1}";
                if (routeId.Length > 128 || !identifiers.Add(routeId))
                {
                    throw new InvalidDataException("Cable feature ids are not unique or exceed the route id limit.");
                }
                var start = sourceCoordinates[0];
                var end = sourceCoordinates[^1];
                cables.Add(new RouteCable(routeId, name, measuredLength, start, end, sourceCoordinates, coordinates));
                if (cables.Count > MaximumRouteCableRows)
                {
                    return ([], true);
                }
            }
        }
        return (cables, false);
    }

    internal static string BuildRouteCableSql(FiberNetworkTableDefinition table, CableMapping mapping)
    {
        var source = $"{QuoteIdentifier(table.SchemaName)}.{QuoteIdentifier(table.TableName)}";
        var geometry = $"c.{QuoteIdentifier(mapping.GeometryColumn)}";
        var featureId = $"c.{QuoteIdentifier(mapping.FeatureIdColumn)}";
        var status = $"c.{QuoteIdentifier(mapping.StatusColumn)}";
        return $"""
            SELECT TOP (@rowLimit)
                {featureId},
                c.{QuoteIdentifier(mapping.SpanColumn)},
                c.{QuoteIdentifier(mapping.DisplayNameColumn)},
                c.{QuoteIdentifier(mapping.LengthColumn)},
                {geometry}.STAsBinary(),
                {geometry}.STSrid
            FROM {source} AS c
            WHERE {geometry} IS NOT NULL
                AND {geometry}.STIsEmpty() = 0
                AND TRY_CONVERT(int, {status}) = 101
            ORDER BY {featureId};
            """;
    }

    internal static RoutePointResolution ResolveRoutePoint(IReadOnlyList<RoutePointData> points, string value)
    {
        var normalized = value.Trim();
        var byName = points.Where(point => string.Equals(point.Name, normalized, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (byName.Length == 1) return new(FiberNetworkFailure.None, null, byName[0]);
        if (byName.Length > 1)
        {
            return new(FiberNetworkFailure.Ambiguous, "fiber_route_endpoint_name_ambiguous", null);
        }

        var byId = points.Where(point => RouteIdentifierEquals(point.Id, normalized)).ToArray();
        if (byId.Length == 1) return new(FiberNetworkFailure.None, null, byId[0]);
        return byId.Length > 1
            ? new(FiberNetworkFailure.Ambiguous, "fiber_route_endpoint_id_ambiguous", null)
            : new(FiberNetworkFailure.InvalidRoute, "fiber_route_endpoint_not_found", null);
    }

    internal static RoutePathResult FindUniqueRouteFromPoints(
        IReadOnlyList<RouteCable> cables,
        RoutePointData start,
        RoutePointData end) =>
        FindUniqueRoute(cables, start.SourceCoordinate, end.SourceCoordinate);

    internal static RoutePathResult FindUniqueRoute(
        IReadOnlyList<RouteCable> cables,
        RouteCoordinate start,
        RouteCoordinate end)
    {
        if (start == end)
        {
            return new(FiberNetworkFailure.InvalidRoute, "fiber_route_endpoints_are_identical", null);
        }
        if (cables.Count > MaximumRouteCableRows)
        {
            return new(FiberNetworkFailure.OverLimit, "fiber_route_cable_limit_exceeded", null);
        }

        var coordinates = new List<RouteCoordinate>();
        var nodeByCoordinate = new Dictionary<RouteCoordinate, int>();
        int GetNode(RouteCoordinate coordinate)
        {
            if (nodeByCoordinate.TryGetValue(coordinate, out var existing)) return existing;
            var created = coordinates.Count;
            nodeByCoordinate.Add(coordinate, created);
            coordinates.Add(coordinate);
            return created;
        }

        var startNode = GetNode(start);
        var endNode = GetNode(end);
        var edges = new List<RouteGraphEdge>(cables.Count);
        var cableEndpointCoordinates = new HashSet<RouteCoordinate>();
        var identifiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var cable in cables)
        {
            if (string.IsNullOrWhiteSpace(cable.Id)
                || cable.Id.Length > 128
                || cable.Coordinates.Count < 2
                || cable.Coordinates[0].Length < 2
                || cable.Coordinates[^1].Length < 2
                || cable.SourceCoordinates.Count != cable.Coordinates.Count
                || !double.IsFinite(cable.From.X)
                || !double.IsFinite(cable.From.Y)
                || !double.IsFinite(cable.To.X)
                || !double.IsFinite(cable.To.Y)
                || cable.From != cable.SourceCoordinates[0]
                || cable.To != cable.SourceCoordinates[^1]
                || cable.Coordinates.Any(point => point.Length < 2 || !IsValidCoordinate(point[0], point[1])))
            {
                return new(FiberNetworkFailure.InvalidConfiguration, "fiber_route_cable_geometry_invalid", null);
            }
            if (!identifiers.Add(cable.Id))
            {
                return new(FiberNetworkFailure.Ambiguous, "fiber_route_cable_ids_ambiguous", null);
            }

            var fromNode = GetNode(cable.From);
            var toNode = GetNode(cable.To);
            cableEndpointCoordinates.Add(cable.From);
            cableEndpointCoordinates.Add(cable.To);
            if (fromNode != toNode)
            {
                edges.Add(new RouteGraphEdge(cable, fromNode, toNode));
            }
        }

        if (edges.Count > MaximumRouteCableRows)
        {
            return new(FiberNetworkFailure.OverLimit, "fiber_route_cable_limit_exceeded", null);
        }
        if (!cableEndpointCoordinates.Contains(start))
        {
            return new(FiberNetworkFailure.Disconnected, "fiber_route_start_unattached", null);
        }
        if (!cableEndpointCoordinates.Contains(end))
        {
            return new(FiberNetworkFailure.Disconnected, "fiber_route_end_unattached", null);
        }

        var adjacency = Enumerable.Range(0, coordinates.Count).Select(_ => new List<int>()).ToArray();
        for (var edgeIndex = 0; edgeIndex < edges.Count; edgeIndex++)
        {
            var edge = edges[edgeIndex];
            adjacency[edge.FromNode].Add(edgeIndex);
            adjacency[edge.ToNode].Add(edgeIndex);
        }

        var discovery = new int[coordinates.Count];
        var low = new int[coordinates.Count];
        var parentNode = Enumerable.Repeat(-1, coordinates.Count).ToArray();
        var parentEdge = Enumerable.Repeat(-1, coordinates.Count).ToArray();
        var nextAdjacency = new int[coordinates.Count];
        var bridges = new bool[edges.Count];
        var stack = new Stack<int>();
        var clock = 1;
        discovery[startNode] = low[startNode] = clock++;
        stack.Push(startNode);
        while (stack.Count > 0)
        {
            var node = stack.Peek();
            if (nextAdjacency[node] < adjacency[node].Count)
            {
                var edgeIndex = adjacency[node][nextAdjacency[node]++];
                if (edgeIndex == parentEdge[node]) continue;
                var next = OtherNode(edges[edgeIndex], node);
                if (discovery[next] == 0)
                {
                    parentNode[next] = node;
                    parentEdge[next] = edgeIndex;
                    discovery[next] = low[next] = clock++;
                    stack.Push(next);
                }
                else
                {
                    low[node] = Math.Min(low[node], discovery[next]);
                }
            }
            else
            {
                stack.Pop();
                var parent = parentNode[node];
                if (parent >= 0)
                {
                    var edgeIndex = parentEdge[node];
                    if (low[node] > discovery[parent]) bridges[edgeIndex] = true;
                    low[parent] = Math.Min(low[parent], low[node]);
                }
            }
        }

        if (discovery[endNode] == 0)
        {
            return new(FiberNetworkFailure.Disconnected, "fiber_route_disconnected", null);
        }

        var componentOf = Enumerable.Repeat(-1, coordinates.Count).ToArray();
        var componentNodes = new List<List<int>>();
        for (var node = 0; node < coordinates.Count; node++)
        {
            if (discovery[node] == 0 || componentOf[node] >= 0) continue;
            var componentId = componentNodes.Count;
            var members = new List<int>();
            var queue = new Queue<int>();
            componentOf[node] = componentId;
            queue.Enqueue(node);
            while (queue.Count > 0)
            {
                var current = queue.Dequeue();
                members.Add(current);
                foreach (var edgeIndex in adjacency[current])
                {
                    if (bridges[edgeIndex]) continue;
                    var next = OtherNode(edges[edgeIndex], current);
                    if (componentOf[next] >= 0) continue;
                    componentOf[next] = componentId;
                    queue.Enqueue(next);
                }
            }
            componentNodes.Add(members);
        }

        var startComponent = componentOf[startNode];
        var endComponent = componentOf[endNode];
        if (startComponent == endComponent && startNode != endNode)
        {
            return new(FiberNetworkFailure.Ambiguous, "fiber_route_multiple_paths", null);
        }

        var componentAdjacency = Enumerable.Range(0, componentNodes.Count)
            .Select(_ => new List<(int OtherComponent, int EdgeIndex)>()).ToArray();
        for (var edgeIndex = 0; edgeIndex < edges.Count; edgeIndex++)
        {
            if (!bridges[edgeIndex]) continue;
            var edge = edges[edgeIndex];
            var fromComponent = componentOf[edge.FromNode];
            var toComponent = componentOf[edge.ToNode];
            if (fromComponent < 0 || toComponent < 0 || fromComponent == toComponent)
            {
                return new(FiberNetworkFailure.InvalidConfiguration, "fiber_route_topology_invalid", null);
            }
            componentAdjacency[fromComponent].Add((toComponent, edgeIndex));
            componentAdjacency[toComponent].Add((fromComponent, edgeIndex));
        }

        var previousComponent = Enumerable.Repeat(-1, componentNodes.Count).ToArray();
        var previousBridge = Enumerable.Repeat(-1, componentNodes.Count).ToArray();
        var componentQueue = new Queue<int>();
        previousComponent[startComponent] = startComponent;
        componentQueue.Enqueue(startComponent);
        while (componentQueue.Count > 0 && previousComponent[endComponent] < 0)
        {
            var component = componentQueue.Dequeue();
            foreach (var (otherComponent, edgeIndex) in componentAdjacency[component])
            {
                if (previousComponent[otherComponent] >= 0) continue;
                previousComponent[otherComponent] = component;
                previousBridge[otherComponent] = edgeIndex;
                componentQueue.Enqueue(otherComponent);
            }
        }
        if (previousComponent[endComponent] < 0)
        {
            return new(FiberNetworkFailure.Disconnected, "fiber_route_disconnected", null);
        }

        var blockPath = new List<int>();
        var bridgePath = new List<int>();
        for (var component = endComponent; component != startComponent; component = previousComponent[component])
        {
            blockPath.Add(component);
            bridgePath.Add(previousBridge[component]);
        }
        blockPath.Add(startComponent);
        blockPath.Reverse();
        bridgePath.Reverse();

        var traversals = new List<RouteTraversal>(bridgePath.Count);
        for (var index = 0; index < blockPath.Count; index++)
        {
            var component = blockPath[index];
            var entryNode = index == 0
                ? startNode
                : EndpointInComponent(edges[bridgePath[index - 1]], component, componentOf);
            var exitNode = index == blockPath.Count - 1
                ? endNode
                : EndpointInComponent(edges[bridgePath[index]], component, componentOf);
            if (entryNode != exitNode)
            {
                return new(FiberNetworkFailure.Ambiguous, "fiber_route_multiple_paths", null);
            }
            if (index == blockPath.Count - 1) continue;

            var bridge = edges[bridgePath[index]];
            var nextComponent = blockPath[index + 1];
            var fromNode = EndpointInComponent(bridge, component, componentOf);
            var toNode = EndpointInComponent(bridge, nextComponent, componentOf);
            traversals.Add(new RouteTraversal(
                bridge.Cable,
                coordinates[fromNode],
                coordinates[toNode],
                bridge.FromNode != fromNode));
        }

        return traversals.Count == 0
            ? new(FiberNetworkFailure.Disconnected, "fiber_route_disconnected", null)
            : new(FiberNetworkFailure.None, null, traversals);
    }

    private static RoutePointBuildResult BuildRoutePoints(
        IReadOnlyList<RouteTraversal> traversals,
        RoutePointData start,
        RoutePointData end,
        IReadOnlyList<RoutePointData> points)
    {
        var routePoints = new List<FiberNetworkPoint>();
        for (var index = 0; index <= traversals.Count; index++)
        {
            var sourceCoordinate = index == 0 ? start.SourceCoordinate : traversals[index - 1].To;
            RoutePointData? point;
            if (index == 0)
            {
                point = start;
            }
            else if (index == traversals.Count)
            {
                point = end;
            }
            else
            {
                var matches = points.Where(candidate => candidate.SourceCoordinate == sourceCoordinate).ToArray();
                if (matches.Length > 1)
                {
                    return new(FiberNetworkFailure.Ambiguous, "fiber_route_intermediate_point_ambiguous", null);
                }
                point = matches.SingleOrDefault();
                if (point is null) continue;
            }

            var spanId = index == traversals.Count
                ? traversals[^1].Cable.Id
                : traversals[index].Cable.Id;
            var pointGeometry = JsonSerializer.Serialize(new
            {
                type = "Point",
                coordinates = new[] { point.Coordinate.Longitude, point.Coordinate.Latitude },
            });
            routePoints.Add(new FiberNetworkPoint(
                point.Id,
                point.Kind,
                point.Name,
                index + 1,
                spanId,
                pointGeometry));
        }
        return new(FiberNetworkFailure.None, null, routePoints);
    }

    private static string BuildRouteGeometryJson(RouteTraversal traversal)
    {
        var coordinates = traversal.Reversed
            ? traversal.Cable.Coordinates.Reverse().ToArray()
            : traversal.Cable.Coordinates.ToArray();
        return JsonSerializer.Serialize(new { type = "LineString", coordinates });
    }

    private static bool RouteIdentifierEquals(string left, string right) =>
        string.Equals(left, right, StringComparison.OrdinalIgnoreCase)
        || Guid.TryParse(left, out var leftGuid) && Guid.TryParse(right, out var rightGuid) && leftGuid == rightGuid;

    private static string EndpointFailureCode(string side, string? errorCode) => errorCode switch
    {
        "fiber_route_endpoint_not_found" => $"fiber_route_{side}_station_id_not_found",
        "fiber_route_endpoint_name_ambiguous" => $"fiber_route_{side}_station_id_ambiguous",
        "fiber_route_endpoint_id_ambiguous" => $"fiber_route_{side}_global_id_ambiguous",
        _ => errorCode ?? $"fiber_route_{side}_endpoint_invalid",
    };

    private static int OtherNode(RouteGraphEdge edge, int node) =>
        edge.FromNode == node ? edge.ToNode : edge.FromNode;

    private static int EndpointInComponent(RouteGraphEdge edge, int component, IReadOnlyList<int> componentOf) =>
        componentOf[edge.FromNode] == component ? edge.FromNode : edge.ToNode;

    private static string CoordinateNodeId(RouteCoordinate coordinate) =>
        $"coordinate:{coordinate.X.ToString("R", CultureInfo.InvariantCulture)}:{coordinate.Y.ToString("R", CultureInfo.InvariantCulture)}";

    private static FiberNetworkResult<FiberNetworkRoute> RouteFailure(FiberNetworkFailure failure, string code) =>
        FiberNetworkResult<FiberNetworkRoute>.Failed(failure, code);

    internal readonly record struct RouteCoordinate(double X, double Y);

    internal readonly record struct GeographicCoordinate(double Longitude, double Latitude);

    internal sealed record RoutePointData(
        string Id,
        string Kind,
        string Name,
        RouteCoordinate SourceCoordinate,
        GeographicCoordinate Coordinate);

    internal sealed record RoutePointResolution(FiberNetworkFailure Failure, string? ErrorCode, RoutePointData? Point);

    internal sealed record RouteCable(
        string Id,
        string Name,
        double? LengthM,
        RouteCoordinate From,
        RouteCoordinate To,
        IReadOnlyList<RouteCoordinate> SourceCoordinates,
        IReadOnlyList<double[]> Coordinates);

    internal sealed record RouteTraversal(RouteCable Cable, RouteCoordinate From, RouteCoordinate To, bool Reversed);

    internal sealed record RoutePathResult(
        FiberNetworkFailure Failure,
        string? ErrorCode,
        IReadOnlyList<RouteTraversal>? Traversals);

    private sealed record RouteGraphEdge(RouteCable Cable, int FromNode, int ToNode);

    private sealed record RoutePointBuildResult(
        FiberNetworkFailure Failure,
        string? ErrorCode,
        IReadOnlyList<FiberNetworkPoint>? Points);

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
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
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
                ? null
                : Convert.ToString(reader.GetValue(1), CultureInfo.InvariantCulture)?.Trim();
            if (string.IsNullOrWhiteSpace(displayName)) displayName = id;
            if (displayName.Length > 255) displayName = displayName[..255];
            features.Add(new
            {
                type = "Feature",
                id,
                geometry = new { type = "Point", coordinates = new[] { longitude, latitude } },
                properties = new { id, kind, name = displayName, stationId = displayName, subtypeCode = subtype },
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
                {QuoteIdentifier(mapping.StatusColumn)},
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
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (++rowCount > remainingLimit)
            {
                return ([], true, "");
            }
            if (reader.IsDBNull(0) || reader.IsDBNull(7) || reader.IsDBNull(8)) continue;

            var srid = Convert.ToInt32(reader.GetValue(8), CultureInfo.InvariantCulture);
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
            var statusCode = NullableString(reader, 5);
            var cableClass = classCode is not null && mapping.ClassValues.TryGetValue(classCode, out var mappedClass)
                ? mappedClass
                : null;
            var measuredLengthM = LengthInMeters(reader, 6, mapping.LengthUnit);
            var geometryJson = ParseLineWkb((byte[])reader.GetValue(7), srid);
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
                    statusCode,
                    lengthM = measuredLengthM,
                },
            });
        }
        return (features, false, DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture));
    }

    public static object ParseLineWkb(byte[] wkb, int sourceWkid)
    {
        var (geometryType, coordinates, _) = ParseRouteWkb(wkb, sourceWkid);
        return geometryType switch
        {
            2 => new { type = "LineString", coordinates = coordinates[0] },
            5 => new { type = "MultiLineString", coordinates },
            _ => throw new InvalidDataException("The cable Shape must contain a LineString or MultiLineString."),
        };
    }

    internal static (uint Type, List<List<double[]>> Coordinates, List<List<RouteCoordinate>> SourceCoordinates) ParseRouteWkb(
        byte[] wkb,
        int sourceWkid)
    {
        var offset = 0;
        var parsed = ReadWkbGeometry(wkb, ref offset, sourceWkid);
        if (offset != wkb.Length)
        {
            throw new InvalidDataException("The SQL Shape contains trailing WKB data.");
        }
        return parsed;
    }

    private static (uint Type, List<List<double[]>> Coordinates, List<List<RouteCoordinate>> SourceCoordinates) ReadWkbGeometry(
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
            var sourceLine = new List<RouteCoordinate>((int)pointCount);
            for (var index = 0; index < pointCount; index++)
            {
                var sourceX = ReadDouble(wkb, ref offset, littleEndian);
                var sourceY = ReadDouble(wkb, ref offset, littleEndian);
                sourceLine.Add(new RouteCoordinate(sourceX, sourceY));
                var (longitude, latitude) = ToWgs84(sourceX, sourceY, sourceWkid);
                if (!IsValidCoordinate(longitude, latitude))
                {
                    throw new InvalidDataException("The cable Shape has coordinates outside WGS 84 bounds.");
                }
                line.Add([longitude, latitude]);
            }
            return (type, [line], [sourceLine]);
        }
        if (type == 5)
        {
            var lineCount = ReadUInt32(wkb, ref offset, littleEndian);
            if (lineCount is < 1 or > 100_000) throw new InvalidDataException("The cable Shape has an invalid part count.");
            var lines = new List<List<double[]>>((int)lineCount);
            var sourceLines = new List<List<RouteCoordinate>>((int)lineCount);
            for (var index = 0; index < lineCount; index++)
            {
                var (partType, partCoordinates, partSourceCoordinates) = ReadWkbGeometry(wkb, ref offset, sourceWkid);
                if (partType != 2 || partCoordinates.Count != 1)
                {
                    throw new InvalidDataException("The cable Shape contains a non-line part.");
                }
                lines.Add(partCoordinates[0]);
                sourceLines.Add(partSourceCoordinates[0]);
            }
            return (type, lines, sourceLines);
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
            OptionalField(fields, "status", "status"),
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

    private static string OptionalField(JsonElement fields, string name, string fallback) =>
        fields.TryGetProperty(name, out var value)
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

    internal sealed record PointMapping(
        int SourceWkid,
        string FeatureIdColumn,
        string DisplayNameColumn,
        string PointKindColumn,
        string GeometryColumn,
        IReadOnlyDictionary<string, string> PointKindValues);

    internal sealed record CableMapping(
        int SourceWkid,
        string FeatureIdColumn,
        string SpanColumn,
        string SectionColumn,
        string DisplayNameColumn,
        string LengthColumn,
        string ClassColumn,
        string StatusColumn,
        string GeometryColumn,
        string LengthUnit,
        IReadOnlyDictionary<string, string> ClassValues);
}
