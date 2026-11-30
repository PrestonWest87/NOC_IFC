using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class ShiftLog
{
    public int Id { get; set; }

    public string? Analyst { get; set; }

    public string? AuthorRole { get; set; }

    public DateTime? ShiftDate { get; set; }

    public string? ShiftPeriod { get; set; }

    public string? Content { get; set; }

    public DateTime? CreatedAt { get; set; }

    public bool? IsDeleted { get; set; }
}
