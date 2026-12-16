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
    public void TopologyDiagnosticSqlUsesOnlyBoundedReadOnlyExactShapeMatches()
    {
        var pointTable = new FiberNetworkTableDefinition(
            "splice", "Splice points", "dbo", "sdm_SplicePoint", "point",
            """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype","geometryColumn":"Shape"},"pointKindValues":{"1":"SPLICE_POINT","6":"HANDHOLE"}}""");
        var cableTable = new FiberNetworkTableDefinition(
            "cable", "Cable", "dbo", "sdm_Cable", "cable",
            """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","span":"Span_Number","section":"Section_ID","displayName":"facilityID","measuredLengthM":"Mileage","class":"class","geometryColumn":"Shape"},"classValues":{"A":"AERIAL","B":"BURIED"},"measuredLengthUnit":"MILES"}""");

        var sql = SqlServerFiberTopologyDiagnosticClient.BuildDiagnosticSql(pointTable, cableTable);

        Assert.Contains("TOP (@cableLimit)", sql, StringComparison.Ordinal);
        Assert.Contains("STStartPoint()", sql, StringComparison.Ordinal);
        Assert.Contains("STEndPoint()", sql, StringComparison.Ordinal);
        Assert.Contains("STX = e.X", sql, StringComparison.Ordinal);
        Assert.Contains("STY = e.Y", sql, StringComparison.Ordinal);
        Assert.Contains("[dbo].[sdm_Cable]", sql, StringComparison.Ordinal);
        Assert.Contains("[dbo].[sdm_SplicePoint]", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("INSERT", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("UPDATE", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DELETE", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CREATE", sql, StringComparison.OrdinalIgnoreCase);
    }
}
