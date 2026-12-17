using System.Text.Json;
using NocIfc.Application.Features.Settings;
using NocIfc.Infrastructure.Integrations.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqlServerFiberNetworkProviderTests
{
    [Fact]
    public void ConvertsNad83UtmZone15PointToWgs84()
    {
        var (longitude, latitude) = SqlServerFiberNetworkProvider.ToWgs84(500_000, 0, 26915);

        Assert.Equal(-93, longitude, 8);
        Assert.Equal(0, latitude, 8);
    }

    [Fact]
    public void LeavesWgs84PointCoordinatesUnchanged()
    {
        var (longitude, latitude) = SqlServerFiberNetworkProvider.ToWgs84(-92.3, 34.8, 4326);

        Assert.Equal(-92.3, longitude);
        Assert.Equal(34.8, latitude);
    }

    [Fact]
    public void RejectsUnknownSourceSpatialReference()
    {
        Assert.Throws<NotSupportedException>(() => SqlServerFiberNetworkProvider.ToWgs84(1, 2, 3857));
    }

    [Fact]
    public void ConvertsSqlLineWkbToWgs84GeoJson()
    {
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, System.Text.Encoding.UTF8, leaveOpen: true))
        {
            writer.Write((byte)1);
            writer.Write((uint)2);
            writer.Write((uint)2);
            writer.Write(500_000d);
            writer.Write(0d);
            writer.Write(500_001d);
            writer.Write(0d);
        }

        var geometry = JsonSerializer.SerializeToElement(
            SqlServerFiberNetworkProvider.ParseLineWkb(stream.ToArray(), 26915));

        Assert.Equal("LineString", geometry.GetProperty("type").GetString());
        var firstPoint = geometry.GetProperty("coordinates")[0];
        Assert.Equal(-93, firstPoint[0].GetDouble(), 8);
        Assert.Equal(0, firstPoint[1].GetDouble(), 8);
    }

    [Fact]
    public void PreservesSourceShapeCoordinatesAlongsideWgs84RouteGeometry()
    {
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, System.Text.Encoding.UTF8, leaveOpen: true))
        {
            writer.Write((byte)1);
            writer.Write((uint)2);
            writer.Write((uint)2);
            writer.Write(500_000d);
            writer.Write(3_900_000d);
            writer.Write(500_010d);
            writer.Write(3_900_000d);
        }

        var parsed = SqlServerFiberNetworkProvider.ParseRouteWkb(stream.ToArray(), 26915);
        var expectedStart = SqlServerFiberNetworkProvider.ToWgs84(500_000, 3_900_000, 26915);

        Assert.Equal(new SqlServerFiberNetworkProvider.RouteCoordinate(500_000, 3_900_000), parsed.SourceCoordinates[0][0]);
        Assert.Equal(new SqlServerFiberNetworkProvider.RouteCoordinate(500_010, 3_900_000), parsed.SourceCoordinates[0][1]);
        Assert.Equal(expectedStart.Longitude, parsed.Coordinates[0][0][0], 10);
        Assert.Equal(expectedStart.Latitude, parsed.Coordinates[0][0][1], 10);
    }

    [Theory]
    [InlineData("MILES", 1_609.344)]
    [InlineData("FEET", 0.3048)]
    [InlineData("KILOMETERS", 1_000)]
    public void NormalizesSourceLengthUnitsToMeters(string unit, double expectedMeters)
    {
        Assert.Equal(expectedMeters, SqlServerFiberNetworkProvider.ConvertLengthToMeters(1, unit)!.Value, 6);
        Assert.Null(SqlServerFiberNetworkProvider.ConvertLengthToMeters(0, unit));
    }

    [Fact]
    public void FindsUniqueExactEndpointRouteAndOrientsEveryCableInTravelDirection()
    {
        var path = SqlServerFiberNetworkProvider.FindRoute(
        [
            Cable("first", new(1, 0), new(0, 0)),
            Cable("second", new(1, 0), new(2, 0)),
        ],
        new(0, 0),
        new(2, 0));

        Assert.Equal(NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.None, path.Failure);
        Assert.NotNull(path.Traversals);
        Assert.Collection(path.Traversals!,
            first =>
            {
                Assert.Equal("first", first.Cable.Id);
                Assert.True(first.Reversed);
                Assert.Equal(new SqlServerFiberNetworkProvider.RouteCoordinate(0, 0), first.From);
                Assert.Equal(new SqlServerFiberNetworkProvider.RouteCoordinate(1, 0), first.To);
            },
            second =>
            {
                Assert.Equal("second", second.Cable.Id);
                Assert.False(second.Reversed);
            });
    }

    [Fact]
    public void ConnectsUsingRawSourceShapeCoordinatesWhileKeepingWgs84ForDrawing()
    {
        var sourceStart = new SqlServerFiberNetworkProvider.RouteCoordinate(500_000, 3_900_000);
        var sourceEnd = new SqlServerFiberNetworkProvider.RouteCoordinate(500_010, 3_900_000);
        var start = new SqlServerFiberNetworkProvider.RoutePointData(
            "start-global-id", "SPLICE_POINT", "STATION-START", sourceStart,
            new SqlServerFiberNetworkProvider.GeographicCoordinate(-93, 35.2));
        var end = new SqlServerFiberNetworkProvider.RoutePointData(
            "end-global-id", "HANDHOLE", "STATION-END", sourceEnd,
            new SqlServerFiberNetworkProvider.GeographicCoordinate(-92.99989, 35.2));
        var cable = new SqlServerFiberNetworkProvider.RouteCable(
            "cable-global-id",
            "Cable 1",
            10,
            sourceStart,
            sourceEnd,
            [sourceStart, sourceEnd],
            [[-93, 35.2], [-92.99989, 35.2]]);

        var route = SqlServerFiberNetworkProvider.FindRouteFromPoints([cable], start, end);
        var incorrectCoordinates = SqlServerFiberNetworkProvider.FindRoute(
            [cable],
            new SqlServerFiberNetworkProvider.RouteCoordinate(start.Coordinate.Longitude, start.Coordinate.Latitude),
            new SqlServerFiberNetworkProvider.RouteCoordinate(end.Coordinate.Longitude, end.Coordinate.Latitude));

        Assert.Equal(NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.None, route.Failure);
        Assert.Equal(NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.Disconnected, incorrectCoordinates.Failure);
    }

    [Fact]
    public void IgnoresCycleThatOnlyBranchesOffTheUniqueRoute()
    {
        var path = SqlServerFiberNetworkProvider.FindRoute(
        [
            Cable("start", new(0, 0), new(1, 0)),
            Cable("end", new(1, 0), new(2, 0)),
            Cable("loop-a", new(1, 0), new(1, 1)),
            Cable("loop-b", new(1, 1), new(2, 1)),
            Cable("loop-c", new(2, 1), new(1, 0)),
        ],
        new(0, 0),
        new(2, 0));

        Assert.Equal(NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.None, path.Failure);
        Assert.Equal(new[] { "start", "end" }, path.Traversals!.Select(traversal => traversal.Cable.Id));
    }

    [Fact]
    public void TakesTheShorterSideOfARing()
    {
        // Direct side is 2 long, the other side 1 + sqrt(5) = 3.24: more than 10% longer.
        var path = SqlServerFiberNetworkProvider.FindRoute(
        [
            Cable("direct-a", new(0, 0), new(1, 0)),
            Cable("direct-b", new(1, 0), new(2, 0)),
            Cable("alternate-a", new(0, 0), new(0, 1)),
            Cable("alternate-b", new(0, 1), new(2, 0)),
        ],
        new(0, 0),
        new(2, 0));

        Assert.Equal(NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.None, path.Failure);
        Assert.Equal(new[] { "direct-a", "direct-b" }, path.Traversals!.Select(traversal => traversal.Cable.Id));
    }

    [Fact]
    public void RejectsNearTieAndDisconnectedCablePaths()
    {
        // Sides of 2 and 2 * sqrt(1.04) = 2.04 are within 10% of each other.
        var ambiguous = SqlServerFiberNetworkProvider.FindRoute(
        [
            Cable("direct-a", new(0, 0), new(1, 0)),
            Cable("direct-b", new(1, 0), new(2, 0)),
            Cable("alternate-a", new(0, 0), new(1, 0.2)),
            Cable("alternate-b", new(1, 0.2), new(2, 0)),
        ],
        new(0, 0),
        new(2, 0));
        var disconnected = SqlServerFiberNetworkProvider.FindRoute(
            [Cable("isolated", new(4, 0), new(5, 0))],
            new(0, 0),
            new(2, 0));
        var noTolerance = SqlServerFiberNetworkProvider.FindRoute(
            [Cable("exact-only", new(0, 0), new(2, 0))],
            new(0.0000001, 0),
            new(2, 0));
        var endUnattached = SqlServerFiberNetworkProvider.FindRoute(
            [Cable("start-only", new(0, 0), new(1, 0))],
            new(0, 0),
            new(2, 0));

        Assert.Equal(NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.Ambiguous, ambiguous.Failure);
        Assert.Equal(NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.Disconnected, disconnected.Failure);
        Assert.Equal("fiber_route_start_unattached", disconnected.ErrorCode);
        Assert.Equal(NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.Disconnected, noTolerance.Failure);
        Assert.Equal("fiber_route_start_unattached", noTolerance.ErrorCode);
        Assert.Equal("fiber_route_end_unattached", endUnattached.ErrorCode);
    }

    [Fact]
    public void ResolvesRouteEndpointsByFeatureIdOrDisplayNameAndRejectsDuplicateNames()
    {
        var point = new SqlServerFiberNetworkProvider.RoutePointData(
            "{A1B2C3D4-E5F6-4A1B-8C9D-0123456789AB}", "SPLICE_POINT", "SP-12",
            new SqlServerFiberNetworkProvider.RouteCoordinate(500_000, 3_900_000),
            new SqlServerFiberNetworkProvider.GeographicCoordinate(-93, 35.2));
        var points = new[] { point };

        Assert.Equal(point, SqlServerFiberNetworkProvider.ResolveRoutePoint(points, "sp-12").Point);
        Assert.Equal(point, SqlServerFiberNetworkProvider.ResolveRoutePoint(points, "a1b2c3d4-e5f6-4a1b-8c9d-0123456789ab").Point);
        var stationIdCollision = SqlServerFiberNetworkProvider.ResolveRoutePoint(
            [point, point with { Id = "SP-12", Name = "Other station" }], "SP-12");
        Assert.Equal(point, stationIdCollision.Point);
        Assert.Equal(
            NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkFailure.Ambiguous,
            SqlServerFiberNetworkProvider.ResolveRoutePoint([point, point with { Id = "another-id" }], "SP-12").Failure);
    }

    [Fact]
    public void RouteSqlBoundsRowsAndSelectsOnlyAllowedPointAndCableTypes()
    {
        var pointTable = new FiberNetworkTableDefinition(
            "splice", "Splice points", "dbo", "sdm_SplicePoint", "point", "{}");
        var cableTable = new FiberNetworkTableDefinition(
            "cable", "Cable", "dbo", "sdm_Cable", "cable", "{}");
        var pointMapping = new SqlServerFiberNetworkProvider.PointMapping(
            26915, "GlobalID", "stationID", "Subtype", "Shape",
            new Dictionary<string, string> { ["1"] = "SPLICE_POINT", ["6"] = "HANDHOLE" });
        var cableMapping = new SqlServerFiberNetworkProvider.CableMapping(
            26915, "GlobalID", "Span_Number", "Section_ID", "facilityID", "Mileage", "class", "status", "Shape", "MILES",
            new Dictionary<string, string>(), ["101"], "Enabled");

        var lookupSql = SqlServerFiberNetworkProvider.BuildRoutePointSql(pointTable, pointMapping, "geometry", 2, 2, 4, false);
        var windowSql = SqlServerFiberNetworkProvider.BuildRoutePointSql(pointTable, pointMapping, "geometry", 2, 0, 0, true);
        var cableSql = SqlServerFiberNetworkProvider.BuildRouteCableSql(cableTable, cableMapping, "geometry", true);
        var wholeTableSql = SqlServerFiberNetworkProvider.BuildRouteCableSql(cableTable, cableMapping with { EnabledColumn = null }, "geometry", false);

        // Point kinds and statuses come from the mapping as parameters, never literals in the SQL.
        Assert.Contains("TOP (@rowLimit)", lookupSql, StringComparison.Ordinal);
        Assert.Contains("p.[Subtype]))) IN (@kind0, @kind1)", lookupSql, StringComparison.Ordinal);
        Assert.Contains("IN (@name0, @name1)", lookupSql, StringComparison.Ordinal);
        Assert.Contains("IN (@id0, @id1, @id2, @id3)", lookupSql, StringComparison.Ordinal);
        Assert.DoesNotContain("@window", lookupSql, StringComparison.Ordinal);
        Assert.Contains("STIntersects(geometry::STGeomFromText(@window, @sourceWkid))", windowSql, StringComparison.Ordinal);
        Assert.DoesNotContain("@name", windowSql, StringComparison.Ordinal);
        Assert.Contains("TOP (@rowLimit)", cableSql, StringComparison.Ordinal);
        Assert.Contains("c.[status]))) IN (@status0)", cableSql, StringComparison.Ordinal);
        Assert.Contains("ISNULL(TRY_CONVERT(int, c.[Enabled]), 1) <> 0", cableSql, StringComparison.Ordinal);
        Assert.Contains("@window", cableSql, StringComparison.Ordinal);
        Assert.DoesNotContain("101", cableSql, StringComparison.Ordinal);
        Assert.DoesNotContain("Enabled", wholeTableSql, StringComparison.Ordinal);
        Assert.DoesNotContain("@window", wholeTableSql, StringComparison.Ordinal);
    }

    [Fact]
    public void ExistingStatusValuesDefaultToTheContractCode()
    {
        using var legacy = JsonDocument.Parse("""{"fields":{}}""");
        using var custom = JsonDocument.Parse("""{"existingStatusValues":[" 101 ","5","5"]}""");

        Assert.Equal(["101"], SqlServerFiberNetworkProvider.ExistingStatusValuesOf(legacy.RootElement));
        Assert.Equal(["101", "5"], SqlServerFiberNetworkProvider.ExistingStatusValuesOf(custom.RootElement));
    }

    [Fact]
    public void TopologyDiagnosticSqlUsesOnlyBoundedReadOnlyExactShapeMatches()
    {
        var pointTable = new FiberNetworkTableDefinition(
            "splice", "Splice points", "dbo", "sdm_SplicePoint", "point",
            """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype","geometryColumn":"Shape"},"pointKindValues":{"1":"SPLICE_POINT","6":"HANDHOLE"}}""");
        var cableTable = new FiberNetworkTableDefinition(
            "cable", "Cable", "dbo", "sdm_Cable", "cable",
            """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","span":"Span_Number","section":"Section_ID","displayName":"facilityID","measuredLengthM":"Mileage","class":"class","status":"status","geometryColumn":"Shape"},"classValues":{"A":"AERIAL","B":"BURIED"},"measuredLengthUnit":"MILES"}""");

        var sql = SqlServerFiberTopologyDiagnosticClient.BuildDiagnosticSql(pointTable, cableTable);

        Assert.Contains("TOP (@cableLimit)", sql, StringComparison.Ordinal);
        Assert.Contains("STStartPoint()", sql, StringComparison.Ordinal);
        Assert.Contains("STEndPoint()", sql, StringComparison.Ordinal);
        Assert.Contains("STX = e.X", sql, StringComparison.Ordinal);
        Assert.Contains("STY = e.Y", sql, StringComparison.Ordinal);
        Assert.Contains("TRY_CONVERT(int, p.[Subtype]) IN (1, 6)", sql, StringComparison.Ordinal);
        Assert.Contains("[dbo].[sdm_Cable]", sql, StringComparison.Ordinal);
        Assert.Contains("[dbo].[sdm_SplicePoint]", sql, StringComparison.Ordinal);
        Assert.Contains("TRY_CONVERT(int, c.[status]) = 101", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("INSERT", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("UPDATE", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DELETE", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CREATE", sql, StringComparison.OrdinalIgnoreCase);

        var legacyCableTable = cableTable with
        {
            SchemaJson = cableTable.SchemaJson.Replace(",\"status\":\"status\"", "", StringComparison.Ordinal),
        };
        Assert.Contains("TRY_CONVERT(int, c.[status]) = 101", SqlServerFiberTopologyDiagnosticClient.BuildDiagnosticSql(pointTable, legacyCableTable), StringComparison.Ordinal);
    }

    private static SqlServerFiberNetworkProvider.RouteCable Cable(
        string id,
        SqlServerFiberNetworkProvider.RouteCoordinate from,
        SqlServerFiberNetworkProvider.RouteCoordinate to) =>
        new(id, id, 100, from, to, [from, to],
        [
            [from.X, from.Y],
            [to.X, to.Y],
        ]);
}
