using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class EffectiveAccessTests
{
    [Fact]
    public void HasChecksExactPermissionIds()
    {
        var access = new EffectiveAccess(["page.dashboards", "aiops.alerts.acknowledge"], ["NOC"]);

        Assert.True(access.Has("aiops.alerts.acknowledge"));
        Assert.False(access.Has("Action: Acknowledge RCA Alerts"));
        Assert.True(access.HasAny("backup.manage", "page.dashboards"));
        Assert.False(access.HasAny("backup.manage", "system.admin"));
        Assert.False(access.IsAdministrator);
    }

    [Fact]
    public void SiteTypesAreExactAndNullIsDenied()
    {
        var access = new EffectiveAccess([], ["NOC", "Data Center"]);

        Assert.True(access.CanAccessSiteType("Data Center"));
        Assert.False(access.CanAccessSiteType("data center"));
        Assert.False(access.CanAccessSiteType(null));
    }

    [Fact]
    public void AdministratorExpansionGrantsEveryCatalogIdAndGivenSiteTypes()
    {
        var access = PermissionCatalog.ExpandAdministrator(["NOC"]);

        Assert.True(access.IsAdministrator);
        Assert.All(PermissionCatalog.AllIds, id => Assert.True(access.Has(id)));
        Assert.True(access.CanAccessSiteType("NOC"));
    }

    [Fact]
    public void UnknownStoredIdsGrantNothingBeyondThemselves()
    {
        var access = new EffectiveAccess(["future.permission"], []);

        Assert.False(access.Has("page.dashboards"));
        Assert.Empty(EffectiveAccess.None.Permissions);
    }
}
