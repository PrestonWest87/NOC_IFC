using System.Text.RegularExpressions;
using NocIfc.Application.Features.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class PermissionCatalogTests
{
    [Fact]
    public void CatalogIdsAreUniqueLowercaseDottedAndLabelsKeepLegacyText()
    {
        Assert.Equal(PermissionCatalog.AllIds.Count, PermissionCatalog.AllIds.Distinct(StringComparer.Ordinal).Count());
        Assert.All(PermissionCatalog.AllIds, id => Assert.Matches(new Regex("^[a-z][a-z0-9-]*(\\.[a-z0-9-]+)+$"), id));
        Assert.Equal("Action: Manage Users", PermissionCatalog.LabelFor("identity.users.manage"));
        Assert.Equal("/admin", PermissionCatalog.RouteForPage("page.admin"));
        Assert.True(PermissionCatalog.ContainsTabForPage("page.admin", "tab.admin.audit-log"));
        Assert.False(PermissionCatalog.ContainsTabForPage("page.dashboards", "tab.admin.audit-log"));
    }

    [Fact]
    public void CatalogContainsSystemAdminAreaAndOperationalEmailAbilities()
    {
        string[] expected =
        [
            "system.admin", "email.operational.send", "email.operational.schedule", "email.templates.manage",
            "settings.facilities.manage", "settings.email-contacts.manage", "settings.network-orders.manage",
            "settings.assets.manage", "settings.rss.manage", "resources.settings.manage", "settings.ai-smtp.manage", "backup.manage",
            "danger-zone.execute", "admin.legacy-api",
        ];
        Assert.All(expected, id => Assert.True(PermissionCatalog.ContainsId(id), id));
    }

    [Fact]
    public void FrozenLegacyMapTargetsExistAndCoversEveryLegacyLabel()
    {
        Assert.All(RbacLegacyPermissionMap.Rows, row => Assert.True(PermissionCatalog.ContainsId(row.PermissionId), row.PermissionId));

        var mapped = RbacLegacyPermissionMap.Rows.Select(row => row.LegacyKey).ToHashSet(StringComparer.Ordinal);
        var legacyLabels = PermissionCatalog.AllIds
            .Select(PermissionCatalog.LabelFor)
            .Where(label => !label.StartsWith("Admin: ", StringComparison.Ordinal) && !label.StartsWith("System: ", StringComparison.Ordinal))
            .Where(label => label is not ("Action: Send Operational Email" or "Action: Schedule Operational Email" or "Action: Delete Roles"
                or "Action: Manage Report Library" or "Action: View All Shift Log Roles"))
            // Added after the conversion, granted by GrantRbacFollowUpPermissions instead of the frozen map.
            .Where(label => !label.StartsWith("Tab: Resource Allocation -> ", StringComparison.Ordinal));
        Assert.All(legacyLabels, label => Assert.Contains(label, mapped));
        Assert.Contains("Resource Management", mapped);
        Assert.Empty(RbacLegacyPermissionMap.RetiredLegacyKeys.Intersect(mapped));
    }

    [Fact]
    public void OperationalEmailPageSplitsIntoSendAndSchedule()
    {
        var targets = RbacLegacyPermissionMap.Rows.Where(row => row.LegacyKey == "Operational Email").Select(row => row.PermissionId);
        Assert.Equal(["page.operational-email", "email.operational.send", "email.operational.schedule"], targets);
    }
}
