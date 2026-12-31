using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Application.Features.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.EntityFramework.Entities;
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
        Assert.True(PermissionCatalog.IsElevated("settings.auth.manage"));
        Assert.True(PermissionCatalog.IsElevated("tab.admin.auth"));
        Assert.False(PermissionCatalog.ContainsTabForPage("page.dashboards", "tab.admin.audit-log"));
    }

    [Fact]
    public void CatalogContainsSystemAdminAreaAndOperationalEmailAbilities()
    {
        string[] expected =
        [
            "system.admin", "email.operational.send", "email.operational.schedule", "email.templates.manage",
            "settings.facilities.manage", "settings.email-contacts.manage", "settings.network-orders.manage",
            "settings.assets.manage", "settings.rss.manage", "resources.settings.manage", "settings.ai-smtp.manage",
            "settings.auth.manage", "backup.manage",
            "danger-zone.execute", "admin.legacy-api",
        ];
        Assert.All(expected, id => Assert.True(PermissionCatalog.ContainsId(id), id));
    }

    [Fact]
    public void FrozenLegacyMapRetainsRetiredIdsAndCoversEveryActiveLegacyLabel()
    {
        var retiredPermissionIds = new HashSet<string>(StringComparer.Ordinal)
        {
            "page.threat-hunting",
            "tab.threat-hunting.ioc",
            "tab.threat-hunting.hunt",
            "tab.threat-hunting.siem"
        };
        var mappedRetiredIds = RbacLegacyPermissionMap.Rows
            .Where(row => retiredPermissionIds.Contains(row.PermissionId))
            .Select(row => row.PermissionId)
            .ToHashSet(StringComparer.Ordinal);
        Assert.True(retiredPermissionIds.SetEquals(mappedRetiredIds));

        Assert.All(
            RbacLegacyPermissionMap.Rows.Where(row => !retiredPermissionIds.Contains(row.PermissionId)),
            row => Assert.True(PermissionCatalog.ContainsId(row.PermissionId), row.PermissionId));

        var mapped = RbacLegacyPermissionMap.Rows.Select(row => row.LegacyKey).ToHashSet(StringComparer.Ordinal);
        var legacyLabels = PermissionCatalog.AllIds
            .Where(id => PermissionCatalog.AreaFor(id) != "fiber")
            .Select(PermissionCatalog.LabelFor)
            .Where(label => !label.StartsWith("Admin: ", StringComparison.Ordinal) && !label.StartsWith("System: ", StringComparison.Ordinal))
            .Where(label => label is not ("Action: Send Operational Email" or "Action: Schedule Operational Email" or "Action: Delete Roles"
                or "Action: Manage Report Library" or "Action: View All Shift Log Roles" or "Tab: Dashboards -> Infrastructure" or "Action: Manage Infrastructure Data"))
            // Added after the conversion, granted by GrantRbacFollowUpPermissions instead of the frozen map.
            .Where(label => !label.StartsWith("Tab: Resource Allocation -> ", StringComparison.Ordinal))
            .Where(label => label != "Tab: Settings -> Auth");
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

    [Fact]
    public void FiberIncidentPermissionsAreCataloguedButNotGrantedToAnalystOrExistingCustomRoles()
    {
        const string pageId = "page.fiber-incidents";
        string[] actionIds =
        [
            "fiber.incidents.create",
            "fiber.incidents.manage",
            "fiber.incidents.close",
            "fiber.incidents.communications.send",
        ];

        Assert.Contains(pageId, PermissionCatalog.PageIds);
        Assert.Equal("Fiber Incident Console", PermissionCatalog.LabelFor(pageId));
        Assert.Equal("/fiber-incidents", PermissionCatalog.RouteForPage(pageId));
        Assert.Equal("fiber.admin", PermissionCatalog.AdminPermissionFor("fiber"));
        Assert.True(PermissionCatalog.IsElevated("fiber.admin"));
        foreach (var actionId in actionIds)
        {
            Assert.True(PermissionCatalog.ContainsId(actionId));
            Assert.Equal("fiber", PermissionCatalog.AreaFor(actionId));
        }

        using var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        var options = new DbContextOptionsBuilder<NocIfcDbContext>().UseSqlite(connection).Options;
        using var context = new NocIfcDbContext(options);
        context.Database.EnsureCreated();
        var customRole = new Role { Name = "custom-operator" };
        context.Roles.Add(customRole);
        context.SaveChanges();
        context.RolePermissions.Add(new RolePermission { RoleId = customRole.Id, PermissionId = "resources.manage" });
        context.SaveChanges();

        DatabaseSeeder.Seed(context, new SeedOptions(null, null, false), NullLogger.Instance);

        var analyst = context.Roles.Single(role => role.Name == "analyst");
        var custom = context.Roles.Single(role => role.Name == "custom-operator");
        var fiberPermissions = actionIds.Append(pageId).ToArray();
        var analystGrants = context.RolePermissions.Where(grant => grant.RoleId == analyst.Id)
            .Select(grant => grant.PermissionId).ToArray();
        var customGrants = context.RolePermissions.Where(grant => grant.RoleId == custom.Id)
            .Select(grant => grant.PermissionId).ToArray();
        Assert.Empty(analystGrants.Intersect(fiberPermissions));
        Assert.Contains("resources.manage", customGrants);
        Assert.Empty(customGrants.Intersect(fiberPermissions));
    }
}
