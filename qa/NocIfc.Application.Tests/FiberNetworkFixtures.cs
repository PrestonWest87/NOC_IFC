using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Application.Tests;

internal static class FiberNetworkFixtures
{
    public const string SpliceEndpoint =
        "https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3";
    public const string CableEndpoint =
        "https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/0";

    public static readonly IReadOnlyList<GisLinkDefinition> Links =
    [
        new GisLinkDefinition(
            "splice",
            "Splice points",
            SpliceEndpoint,
            """{"sourceWkid":26915,"fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype"},"pointKindValues":{"fixture-splice":"SPLICE_POINT","fixture-handhole":"HANDHOLE"}}"""),
        new GisLinkDefinition(
            "cable",
            "Cable spans",
            CableEndpoint,
            """{"sourceWkid":26915,"fields":{"featureId":"GlobalID","spanId":"Span_ID","displayName":"Span_ID","measuredLengthM":"meters"}}"""),
    ];

    public static FiberNetworkRoute ConnectedRoute() => new(
        "SPL-100",
        "SPL-220",
        new DateTime(2026, 12, 11, 18, 0, 0, DateTimeKind.Utc),
        "cable",
        "Cable spans",
        "fixture-revision-1",
        4_000,
        [
            new FiberNetworkSpan(
                "SPAN-101", "North feeder 101", 1, "SPL-100", "SPL-120",
                """{"type":"LineString","coordinates":[[-92.27,34.75],[-92.26,34.76]]}""",
                1_000),
            new FiberNetworkSpan(
                "SPAN-102", "North feeder 102", 2, "SPL-120", "SPL-220",
                """{"type":"LineString","coordinates":[[-92.26,34.76],[-92.25,34.77]]}""",
                3_000),
        ],
        // Numbered as the tracer does: the point at the start of span N has sequence N, the route end N + 1.
        [
            new FiberNetworkPoint(
                "SPL-100", "SPLICE_POINT", "Splice 100", 1, "SPAN-101",
                """{"type":"Point","coordinates":[-92.27,34.75]}"""),
            new FiberNetworkPoint(
                "SPL-120", "SPLICE_POINT", "Splice 120", 2, "SPAN-101",
                """{"type":"Point","coordinates":[-92.26,34.76]}"""),
            new FiberNetworkPoint(
                "HH-17", "HANDHOLE", "Handhole 17", 2, "SPAN-101",
                """{"type":"Point","coordinates":[-92.26,34.76]}"""),
            new FiberNetworkPoint(
                "SPL-220", "SPLICE_POINT", "Splice 220", 3, "SPAN-102",
                """{"type":"Point","coordinates":[-92.25,34.77]}"""),
        ]);

    public static FiberNetworkRoute RouteWithMalformedGeometry()
    {
        var route = ConnectedRoute();
        return route with
        {
            Spans = [route.Spans[0] with { GeometryGeoJson = "not-json" }, route.Spans[1]],
        };
    }

    public static FiberNetworkResult<FiberNetworkRoute> DisconnectedRoute() =>
        FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Disconnected, "route_disconnected");

    public static FiberNetworkResult<FiberNetworkRoute> AmbiguousRoute() =>
        FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Ambiguous, "route_ambiguous");

    public static FiberNetworkResult<FiberNetworkRoute> UnavailableRoute() =>
        FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Unavailable, "fiber_network_unavailable");

    public static FiberNetworkResult<FiberNetworkRoute> AuthenticationFailedRoute() =>
        FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.AuthenticationFailed, "gis_authentication_failed");

    public static FiberNetworkResult<FiberNetworkLayer> OverLimitLayer() =>
        FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.OverLimit, "gis_over_limit");

    public static IReadOnlyList<FakeArcGisFeature> PaginatedCableFeatures() =>
        Enumerable.Range(1, 2_001)
            .Select(id => new FakeArcGisFeature(
                id,
                $"SPAN-{id:D4}",
                "meters",
                id == 1 ? 0 : 10,
                """{"type":"LineString","coordinates":[[-92.27,34.75],[-92.26,34.76]]}"""))
            .ToArray();
}

internal sealed record FakeArcGisFeature(
    long ObjectId,
    string SpanId,
    string MeasuredLengthField,
    double? MeasuredLengthM,
    string GeometryJson);
