namespace NocIfc.Domain.Reporting;

/// <summary>
/// A device's availability percentage (0–100) for the hour starting at <paramref name="SampledAtUtc"/>, plus the average
/// response time (ms), packet loss (%), and percent down when the report table has those columns. <paramref name="Node"/>
/// is the SolarWinds node caption; SWF and Network Backbone rows also name an <paramref name="Interface"/> and its
/// <paramref name="Description"/>. A metric's hourly average across its devices has an empty <paramref name="Node"/>.
/// </summary>
public sealed record InfrastructureStabilitySample(
    string Metric,
    DateTime SampledAtUtc,
    double Availability,
    double? ResponseTimeMs = null,
    double? PacketLoss = null,
    double? PercentDown = null,
    string Node = "",
    string Interface = "",
    string Description = "");

/// <summary>
/// One device or interface over a window: its averages, the hours it reported, and its lowest hour. <paramref name="Site"/>
/// is the AIOps site its SolarWinds alerts most recently mapped to, null when none did.
/// </summary>
public sealed record InfrastructureStabilityDeviceSummary(
    string Node,
    string Interface,
    string Description,
    string? Site,
    int Hours,
    double Availability,
    double? ResponseTimeMs,
    double? PacketLoss,
    double? PercentDown,
    double LowestAvailability,
    DateTime LowestAtUtc);
