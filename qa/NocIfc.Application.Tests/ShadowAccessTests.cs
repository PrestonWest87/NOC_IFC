using NocIfc.Tests;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ShadowAccessTests
{
    private static readonly ShadowAccess Shadow = new(
        new StubRoles([
            new RoleDefinition(1, "resources-operator", ["page.resources", "resources.manage"], ["NOC"]),
            new RoleDefinition(2, "logbook-operator", ["page.shift-logbook"], []),
            new RoleDefinition(3, "full admin", ["system.admin"], []),
        ]),
        new SiteTypeQueries(new StubSites()));

    [Fact]
    public async Task AdministratorTakesOnExactlyTheUnionOfChosenRoles()
    {
        var user = await Shadow.ApplyAsync(TestIdentity.Admin(), "resources-operator, logbook-operator,missing", CancellationToken.None);

        Assert.True(user.IsShadow);
        Assert.False(user.IsAdministrator);
        Assert.Equal(new[] { "resources-operator", "logbook-operator" }, user.Roles);
        Assert.Equal(new[] { "page.resources", "page.shift-logbook", "resources.manage" }, user.Access.Permissions.Order());
        Assert.Equal(new[] { "NOC" }, user.Access.SiteTypes);
        Assert.Equal(1, user.Id); // actions are still audited as the administrator
    }

    [Fact]
    public async Task EscapedRoleNamesAndSystemAdminRolesResolve()
    {
        var user = await Shadow.ApplyAsync(TestIdentity.Admin(), "full%20admin", CancellationToken.None);
        Assert.True(user.IsShadow);
        Assert.True(user.IsAdministrator);
    }

    [Fact]
    public async Task NonAdministratorsAndEmptyHeadersAreLeftUntouched()
    {
        var viewer = TestIdentity.User(5, "viewer", null, ["page.dashboards"], [], []);
        Assert.Same(viewer, await Shadow.ApplyAsync(viewer, "resources-operator", CancellationToken.None));
        var admin = TestIdentity.Admin();
        Assert.Same(admin, await Shadow.ApplyAsync(admin, " ", CancellationToken.None));
    }

    private sealed class StubRoles(IReadOnlyList<RoleDefinition> roles) : IRoleDirectory
    {
        public Task<IReadOnlyList<RoleDefinition>> GetAllAsync(CancellationToken cancellationToken) => Task.FromResult(roles);
    }

    private sealed class StubSites : ISiteTypeDirectory
    {
        public Task<IReadOnlyList<string>> GetDatabaseSiteTypesAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<string>>(["NOC", "SOC"]);
    }
}
