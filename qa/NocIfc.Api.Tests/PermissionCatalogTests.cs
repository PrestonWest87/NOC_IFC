using System.Text.Json;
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
    public void SharedCatalogContainsCurrentRoleEditorKeysWithoutRetiredModelPermissions()
    {
        var catalog = PermissionCatalog.Value;
        var actions = catalog.GetProperty("actions").EnumerateArray()
            .Select(item => item.GetProperty("key").GetString())
            .ToArray();
        var settingsTabs = catalog.GetProperty("tabs").GetProperty("settings").EnumerateArray()
            .Select(item => item.GetProperty("key").GetString())
            .ToArray();

        Assert.Contains("Action: Manage Users", actions);
        Assert.Contains("Action: Manage Roles", actions);
        Assert.DoesNotContain("Action: Train ML Model", actions);
        Assert.DoesNotContain("Tab: Settings -> ML Training", settingsTabs);
        Assert.Contains("Tab: Settings -> Audit Log", settingsTabs);
        Assert.Equal("/admin", PermissionCatalog.RouteForPage("Settings & Admin"));
        Assert.True(PermissionCatalog.ContainsTabForPage("Settings & Admin", "Tab: Settings -> Audit Log"));
        Assert.False(PermissionCatalog.ContainsTabForPage("Global Dashboards", "Tab: Settings -> Audit Log"));
    }

    [Fact]
    public void FiberIncidentPermissionsAreCataloguedButNotGrantedToAnalystOrExistingCustomRoles()
    {
        const string page = "Fiber Incident Console";
        string[] actions =
        [
            "Action: Create Fiber Incidents",
            "Action: Manage Fiber Incidents",
            "Action: Close Fiber Incidents",
            "Action: Send Fiber Incident Updates",
        ];

        Assert.Contains(page, PermissionCatalog.PageKeys);
        Assert.Equal("/fiber-incidents", PermissionCatalog.RouteForPage(page));
        foreach (var action in actions)
        {
            Assert.True(PermissionCatalog.ContainsGrant(action));
        }

        using var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        var options = new DbContextOptionsBuilder<NocIfcDbContext>().UseSqlite(connection).Options;
        using var context = new NocIfcDbContext(options);
        context.Database.EnsureCreated();
        context.Roles.Add(new Role
        {
            Name = "custom-operator",
            AllowedPages = JsonSerializer.Serialize(new[] { "Resource Allocation" }),
            AllowedActions = JsonSerializer.Serialize(new[] { "Action: Manage Resources" }),
            AllowedSiteTypes = "[]",
        });
        context.SaveChanges();

        DatabaseSeeder.Seed(context, new SeedOptions(null, null, false), NullLogger.Instance);

        var analyst = context.Roles.Single(role => role.Name == "analyst");
        var custom = context.Roles.Single(role => role.Name == "custom-operator");
        Assert.DoesNotContain(page, ReadList(analyst.AllowedPages));
        Assert.DoesNotContain(page, ReadList(custom.AllowedPages));
        foreach (var action in actions)
        {
            Assert.DoesNotContain(action, ReadList(analyst.AllowedActions));
            Assert.DoesNotContain(action, ReadList(custom.AllowedActions));
        }
    }

    private static IReadOnlyList<string> ReadList(string? value) =>
        JsonSerializer.Deserialize<List<string>>(value ?? "[]") ?? [];
}
