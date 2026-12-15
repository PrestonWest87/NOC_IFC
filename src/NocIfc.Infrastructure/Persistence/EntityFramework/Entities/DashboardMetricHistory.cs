namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>One UTC hour of Operational dashboard metrics: the highest value each reached in that hour.</summary>
public partial class DashboardMetricHistory
{
    public int Id { get; set; }

    public DateTime RecordedHour { get; set; }

    public int RssCount { get; set; }

    public int CveCount { get; set; }

    public int HazardCount { get; set; }

    public int CloudCount { get; set; }
}
