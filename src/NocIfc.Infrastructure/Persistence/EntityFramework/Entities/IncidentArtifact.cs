namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentArtifact
{
    public int Id { get; set; }
    public int IncidentId { get; set; }
    public string Type { get; set; } = null!;
    public string Status { get; set; } = null!;
    public string MediaType { get; set; } = null!;
    public string FileName { get; set; } = null!;
    public byte[]? ContentBytes { get; set; }
    public long? ByteCount { get; set; }
    public string? Sha256 { get; set; }
    public DateTime? GeneratedAtUtc { get; set; }
    public string? SourceRevision { get; set; }
}
