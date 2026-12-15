using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class DailyThreatScore
{
    public int Id { get; set; }

    public DateTime? RecordDate { get; set; }

    public double? CyberPoints { get; set; }

    public double? PhysicalPoints { get; set; }

    public double? CyberBaseline { get; set; }

    public double? PhysicalBaseline { get; set; }
}
