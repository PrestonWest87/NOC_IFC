using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class CloudMaintenanceNoticeTests
{
    private static readonly DateTime Now = new(2026, 12, 11, 20, 0, 0);

    [Theory]
    // Cisco Statuspage with the ISO window in the title.
    [InlineData("Cisco Secure Connect - [Planned Maintenance] Remote Access (Client), Germany - From 2027-01-13 21:00 UTC to 2027-01-14 01:00 UTC",
        "THIS IS A SCHEDULED EVENT Jan 13 , 2027 , 21:00 UTC - Jan 14 , 2027 , 01:00 UTC", "2027-01-13 21:00", "2027-01-14 01:00")]
    // Statuspage, no year, crossing midnight in Pacific time.
    [InlineData("Network Maintenance in SJC Data Center: December 11, 2026",
        "THIS IS A SCHEDULED EVENT Dec 11 , 22:00 PST - Dec 12 , 04:00 PST Dec 2 , 10:05 PST Scheduled - Zoom will perform network maintenance.",
        "2026-12-12 06:00", "2026-12-12 12:00")]
    // Statuspage, same-day window with one zone at the end.
    [InlineData("Zoom Support Maintenance: December 11, 2026",
        "THIS IS A SCHEDULED EVENT Dec 11 , 16:00 - 20:30 PST Nov 17 , 17:05 PST Scheduled", "2026-12-12 00:00", "2026-12-12 04:30")]
    // Webex Start/Complete.
    [InlineData("Webex Calling Service Maintenance: December 11, 2026",
        "in progress - The maintenance is currently in progress. -- Scheduled Maintenance Window -- Start: Friday, December 11, 2026, 19:00 UTC Complete: Saturday, December 12, 2026, 01:00 UTC --",
        "2026-12-11 19:00", "2026-12-12 01:00")]
    // Cloudflare datacenter notice.
    [InlineData("DFW (Dallas) on 2026-12-16",
        "Dec 2 , 16:54 UTC Scheduled - We will be performing scheduled maintenance in DFW (Dallas) datacenter on 2026-12-16 between 08:00 and 12:00 UTC.",
        "2026-12-16 08:00", "2026-12-16 12:00")]
    // A January notice posted in December without a year.
    [InlineData("Maintenance", "THIS IS A SCHEDULED EVENT Jan 5 , 02:00 - 04:00 UTC", "2027-01-05 02:00", "2027-01-05 04:00")]
    public void ReadsMaintenanceWindows(string title, string description, string start, string end)
    {
        var (isMaintenance, startUtc, endUtc) = CloudMaintenanceNotice.Parse(title, description, Now);
        Assert.True(isMaintenance);
        Assert.Equal(DateTime.Parse(start), startUtc);
        Assert.Equal(DateTime.Parse(end), endUtc);
    }

    [Fact]
    public void IncidentsAreNotMaintenanceAndUnreadableWindowsStayMaintenance()
    {
        var incident = CloudMaintenanceNotice.Parse("Incident with Multiple GitHub Services",
            "Dec 10 , 16:00 UTC Resolved - Between 15:47-15:50 UTC, users may have experienced errors.", Now);
        Assert.False(incident.IsMaintenance);
        var vague = CloudMaintenanceNotice.Parse("Scheduled maintenance for the API", "We will update you soon.", Now);
        Assert.True(vague.IsMaintenance);
        Assert.Null(vague.StartUtc);
    }

    [Fact]
    public void StatusFollowsTheWindow()
    {
        CloudOutageEntry Entry(DateTime? start, DateTime? end, bool resolved = false, string description = "") =>
            new(1, "Zoom", null, "Maintenance", description, null, resolved, Now, null, null, true, start, end);
        Assert.Equal(CloudMaintenanceStatus.Planned, CloudMaintenanceNotice.Status(Entry(Now.AddHours(1), Now.AddHours(2)), Now));
        Assert.Equal(CloudMaintenanceStatus.InProgress, CloudMaintenanceNotice.Status(Entry(Now.AddHours(-1), Now.AddHours(2)), Now));
        Assert.Equal(CloudMaintenanceStatus.Completed, CloudMaintenanceNotice.Status(Entry(Now.AddHours(-3), Now.AddHours(-1)), Now));
        Assert.Equal(CloudMaintenanceStatus.Completed, CloudMaintenanceNotice.Status(Entry(Now.AddHours(1), Now.AddHours(2), resolved: true), Now));
        Assert.Equal(CloudMaintenanceStatus.InProgress, CloudMaintenanceNotice.Status(Entry(null, null, description: "Work is in progress"), Now));
        Assert.Null(CloudMaintenanceNotice.Status(new CloudOutageEntry(1, "AWS", null, "Outage", null, null, false, Now, null, null), Now));
    }
}
