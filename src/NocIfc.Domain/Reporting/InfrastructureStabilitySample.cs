namespace NocIfc.Domain.Reporting;

/// <summary>
/// A metric's availability percentage (0–100) for the hour starting at <paramref name="SampledAtUtc"/>, plus the average
/// response time (ms), packet loss (%), and percent down when the report table has those columns.
/// </summary>
public sealed record InfrastructureStabilitySample(
    string Metric,
    DateTime SampledAtUtc,
    double Availability,
    double? ResponseTimeMs = null,
    double? PacketLoss = null,
    double? PercentDown = null);
