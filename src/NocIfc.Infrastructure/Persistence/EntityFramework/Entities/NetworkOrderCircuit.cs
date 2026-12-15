using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class NetworkOrderCircuit
{
    public int Id { get; set; }

    public string ALocation { get; set; } = null!;

    public string ZLocation { get; set; } = null!;

    public string CircuitNetworkOrderId { get; set; } = null!;

    public string Company { get; set; } = null!;

    public int SortOrder { get; set; }

    public string AssociatedCircuitNetworkOrderIds { get; set; } = null!;
}
