namespace NocIfc.Application.Abstractions.FiberIncidents;

public enum FiberNetworkFailure
{
    None,
    Unavailable,
    AuthenticationFailed,
    InvalidConfiguration,
    UnsupportedQuery,
    OverLimit,
    InvalidRoute,
    Disconnected,
    Ambiguous,
}

public enum GisLinkStatus
{
    NotVerified,
    Available,
    Unavailable,
    AuthenticationFailed,
    InvalidConfiguration,
    UnsupportedQuery,
    OverLimit,
}

public sealed record FiberNetworkResult<T>(
    FiberNetworkFailure Failure,
    T? Value,
    string? ErrorCode)
    where T : class
{
    public bool Succeeded => Failure == FiberNetworkFailure.None && Value is not null;

    public static FiberNetworkResult<T> Success(T value) => new(FiberNetworkFailure.None, value, null);

    public static FiberNetworkResult<T> Failed(FiberNetworkFailure failure, string errorCode) =>
        new(failure, null, errorCode);
}

public sealed record FiberNetworkLinkStatus(
    string LinkId,
    GisLinkStatus Status,
    string? ErrorCode,
    DateTime? LastAttemptAtUtc,
    DateTime? LastSuccessAtUtc,
    string? SourceRevision);

public sealed record FiberNetworkBounds(double West, double South, double East, double North);

public sealed record FiberNetworkLayer(
    string GeoJson,
    string SourceLinkId,
    string SourceLinkName,
    string SourceRevision,
    DateTime RetrievedAtUtc);

public sealed record FiberRouteQuery(string StartSpliceId, string EndSpliceId);

public sealed record FiberNetworkRoute(
    string StartSpliceId,
    string EndSpliceId,
    DateTime RetrievedAtUtc,
    string SourceLinkId,
    string SourceLinkName,
    string SourceRevision,
    double? TotalMeasuredLengthM,
    IReadOnlyList<FiberNetworkSpan> Spans,
    IReadOnlyList<FiberNetworkPoint> Points);

public sealed record FiberNetworkSpan(
    string Id,
    string Name,
    int Sequence,
    string FromNodeId,
    string ToNodeId,
    string GeometryGeoJson,
    double? MeasuredLengthM,
    string? SpanNumber = null,
    string? Section = null);

public sealed record FiberNetworkPoint(
    string Id,
    string Kind,
    string Name,
    int? Sequence,
    string? OnSpanId,
    string GeometryGeoJson);
