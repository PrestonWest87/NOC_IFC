namespace NocIfc.Domain.FiberIncidents;

/// <summary>The latest AI brief (Markdown) for one fiber incident and when it was generated; both null before the first one.</summary>
public sealed record FiberIncidentBrief(string? Content, DateTime? GeneratedAtUtc);
