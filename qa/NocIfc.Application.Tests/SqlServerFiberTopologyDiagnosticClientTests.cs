using NocIfc.Application.Features.Settings;
using NocIfc.Infrastructure.Integrations.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqlServerFiberTopologyDiagnosticClientTests
{
    [Fact]
    public void DiagnosticSqlIsBoundedReadOnlyAndMatchesExactShapeEndpoints()
    {
        var pointTable = new FiberNetworkTableDefinition(
            "splice",
            "Splice points",
            "fiber data",
            "sdm_SplicePoint",
            "point",
            """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype","geometryColumn":"Shape"},"pointKindValues":{"1":"SPLICE_POINT","6":"HANDHOLE"}}""");
        var cableTable = new FiberNetworkTableDefinition(
            "cable",
            "Cable",
            "fiber data",
            "sdm_Cable",
            "cable",
            """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","span":"Span_Number","section":"Section_ID","displayName":"facilityID","measuredLengthM":"Mileage","class":"class","status":"status","geometryColumn":"Shape"},"classValues":{"A":"AERIAL","B":"BURIED"},"measuredLengthUnit":"MILES"}""");

        var sql = SqlServerFiberTopologyDiagnosticClient.BuildDiagnosticSql(pointTable, cableTable);

        Assert.Contains("TOP (@cableLimit)", sql, StringComparison.Ordinal);
        Assert.Contains("STStartPoint()", sql, StringComparison.Ordinal);
        Assert.Contains("STEndPoint()", sql, StringComparison.Ordinal);
        Assert.Contains("STX = e.X", sql, StringComparison.Ordinal);
        Assert.Contains("STY = e.Y", sql, StringComparison.Ordinal);
        Assert.Contains("[fiber data].[sdm_Cable]", sql, StringComparison.Ordinal);
        Assert.Contains("[fiber data].[sdm_SplicePoint]", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("INSERT", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("UPDATE", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DELETE", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CREATE", sql, StringComparison.OrdinalIgnoreCase);
    }
}
