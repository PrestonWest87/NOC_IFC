namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentCircuitSnapshot
{
    public int Id { get; set; }
    public int IncidentId { get; set; }
    public int? SourceDirectoryId { get; set; }
    public string CircuitNetworkOrderId { get; set; } = null!;
    public string Company { get; set; } = null!;
    public string ALocation { get; set; } = null!;
    public string ZLocation { get; set; } = null!;
    public int DisplayOrder { get; set; }
}
