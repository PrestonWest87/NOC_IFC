using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class SchedulerJobConfig
{
    public int Id { get; set; }

    public string JobKey { get; set; } = null!;

    public string ScheduleType { get; set; } = null!;

    public int? EveryValue { get; set; }

    public string? Unit { get; set; }

    public string? RunAt { get; set; }

    public string? Weekday { get; set; }

    public string Timezone { get; set; } = null!;

    public bool Enabled { get; set; }

    public string? UpdatedBy { get; set; }

    public DateTime UpdatedAt { get; set; }
}
