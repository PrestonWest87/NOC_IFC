using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class CveItem
{
    public int Id { get; set; }

    public string? CveId { get; set; }

    public string? Vendor { get; set; }

    public string? Product { get; set; }

    public string? VulnerabilityName { get; set; }

    public DateTime? DateAdded { get; set; }

    public string? Description { get; set; }

    public string? RequiredAction { get; set; }

    public DateOnly? DueDate { get; set; }
}
