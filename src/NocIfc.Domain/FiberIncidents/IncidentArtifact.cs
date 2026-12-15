namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentArtifact(
    int Id,
    int IncidentId,
    string Type,
    string Status,
    string MediaType,
    string FileName,
    byte[]? ContentBytes,
    long? ByteCount,
    string? Sha256,
    DateTime? GeneratedAtUtc,
    string? SourceRevision);
