using System.Text.Json;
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
}
