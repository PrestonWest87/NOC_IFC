using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class DailyBriefing
{
    public int Id { get; set; }

    public DateTime? ReportDate { get; set; }

    public string? Content { get; set; }

    public DateTime? CreatedAt { get; set; }
}
