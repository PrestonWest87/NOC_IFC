using NocIfc.Tests;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class RoleCommandsTests
{
    [Fact]
    public async Task AdministratorCreatesRoleAfterGrantValidationAndDeduplication()
    {
        var store = new StubRoleStore([]);
        var commands = Commands(store);

        var created = await commands.CreateAsync(
            TestIdentity.Admin(),
            new RoleDefinitionInput(
                "  field-operator  ",
                ["page.dashboards", "page.dashboards", "reports.generate"],
                ["NOC", "NOC"]),
            CancellationToken.None);

        Assert.True(created);
        var role = Assert.Single(store.Created);
        Assert.Equal("field-operator", role.Name);
        Assert.Equal(new[] { "page.dashboards", "reports.generate" }, role.Permissions);
        Assert.Equal(new[] { "NOC" }, role.SiteTypes);
        Assert.Equal(1, store.LastActorId);
    }

    [Fact]
    public async Task CreateRejectsLegacyLabelsAndUnknownIds()
    {
        var commands = Commands(new StubRoleStore([]));

        var error = await Assert.ThrowsAsync<RoleCommandException>(() => commands.CreateAsync(
            TestIdentity.Admin(),
            new RoleDefinitionInput("labels", ["Action: Generate Reports"], []),
            CancellationToken.None));

        Assert.Equal(400, error.StatusCode);
        Assert.Contains("Action: Generate Reports", error.Message);
    }

    [Fact]
    public async Task DelegatedEditorCannotGrantPermissionsOutsideItsOwnRoles()
    {
        var store = new StubRoleStore([]);
        var commands = Commands(store);
        var actor = TestIdentity.User(2, "role-editor", "role-editor", ["page.admin"], ["identity.roles.manage"], ["NOC"]);

        var error = await Assert.ThrowsAsync<RoleCommandException>(() => commands.CreateAsync(
            actor,
            new RoleDefinitionInput("limited", ["page.admin", "identity.users.manage"], ["NOC"]),
            CancellationToken.None));

        Assert.Equal(403, error.StatusCode);
        Assert.True(error.PermissionDenied);
        Assert.Empty(store.Created);
    }

    [Fact]
    public async Task DelegatedEditorCannotGrantOrEditFullAdministrativeAccess()
    {
        var superRole = new RoleDefinition(9, "super", [EffectiveAccess.SystemAdmin], []);
        var store = new StubRoleStore([superRole]);
        var commands = Commands(store);
        var actor = TestIdentity.User(2, "role-editor", "role-editor", ["page.admin"], ["identity.roles.manage"], ["NOC"]);

        var grant = await Assert.ThrowsAsync<RoleCommandException>(() => commands.CreateAsync(
            actor, new RoleDefinitionInput("escalate", [EffectiveAccess.SystemAdmin], []), CancellationToken.None));
        var edit = await Assert.ThrowsAsync<RoleCommandException>(() => commands.UpdateAsync(
            actor, "super", new RoleDefinitionInput("super", [], []), CancellationToken.None));

        Assert.Equal(403, grant.StatusCode);
        Assert.Equal(403, edit.StatusCode);
        Assert.Empty(store.Updated);
    }

    [Fact]
    public async Task AdministratorCanEditRoleHoldingFullAdministrativeAccess()
    {
        var store = new StubRoleStore([new RoleDefinition(1, "admin", [EffectiveAccess.SystemAdmin], [])]);

        Assert.True(await Commands(store).UpdateAsync(
            TestIdentity.Admin(), "admin", new RoleDefinitionInput("admin", [EffectiveAccess.SystemAdmin, "page.dashboards"], []), CancellationToken.None));
        Assert.Single(store.Updated);
    }

    [Fact]
    public async Task RoleUpdatePreservesStoredUnknownIdsButCannotAddNewOnes()
    {
        var existing = new RoleDefinition(5, "legacy", ["future.permission"], ["Old Zone"]);
        var store = new StubRoleStore([existing]);
        var commands = Commands(store);

        Assert.True(await commands.UpdateAsync(
            TestIdentity.Admin(), "legacy", new RoleDefinitionInput("legacy", ["future.permission", "page.dashboards"], ["Old Zone"]), CancellationToken.None));
        Assert.Equal(new[] { "future.permission", "page.dashboards" }, Assert.Single(store.Updated).Permissions);

        var unknownPermission = await Assert.ThrowsAsync<RoleCommandException>(() => commands.UpdateAsync(
            TestIdentity.Admin(), "legacy", new RoleDefinitionInput("legacy", ["future.permission", "another.unknown"], ["Old Zone"]), CancellationToken.None));
        var unknownSiteType = await Assert.ThrowsAsync<RoleCommandException>(() => commands.UpdateAsync(
            TestIdentity.Admin(), "legacy", new RoleDefinitionInput("legacy", [], ["Old Zone", "Unknown Zone"]), CancellationToken.None));

        Assert.Equal(400, unknownPermission.StatusCode);
        Assert.Contains("unknown site type", unknownSiteType.Message);
    }

    [Fact]
    public async Task DeleteRemovesAnUnusedCustomRoleAndReportsMissingRoles()
    {
        var store = new StubRoleStore([new RoleDefinition(7, "night-desk", ["page.dashboards"], [])]);
        var commands = Commands(store);

        Assert.True(await commands.DeleteAsync(TestIdentity.Admin(), "night-desk", CancellationToken.None));
        Assert.False(await commands.DeleteAsync(TestIdentity.Admin(), "missing", CancellationToken.None));
        Assert.Equal(["night-desk"], store.Deleted);
        Assert.Equal(1, store.LastActorId);
    }

    [Fact]
    public async Task DeleteRefusesBuiltInRolesRolesInUseAndDelegatedDeletionOfFullAccess()
    {
        var store = new StubRoleStore(
        [
            new RoleDefinition(1, "admin", [EffectiveAccess.SystemAdmin], []),
            new RoleDefinition(8, "super", [EffectiveAccess.SystemAdmin], []),
            new RoleDefinition(9, "busy", ["page.dashboards"], []),
        ])
        { DeleteResult = new RoleDeleteResult(RoleDeleteStatus.InUse, 3, 1) };
        var commands = Commands(store);
        var deleter = TestIdentity.User(2, "deleter", "role-editor", ["page.admin"], ["identity.roles.delete"], []);

        var builtIn = await Assert.ThrowsAsync<RoleCommandException>(() => commands.DeleteAsync(TestIdentity.Admin(), "analyst", CancellationToken.None));
        var fullAccess = await Assert.ThrowsAsync<RoleCommandException>(() => commands.DeleteAsync(deleter, "super", CancellationToken.None));
        var inUse = await Assert.ThrowsAsync<RoleCommandException>(() => commands.DeleteAsync(deleter, "busy", CancellationToken.None));

        Assert.Equal(400, builtIn.StatusCode);
        Assert.Equal(403, fullAccess.StatusCode);
        Assert.Equal(EffectiveAccess.SystemAdmin, fullAccess.Permission);
        Assert.Equal(409, inUse.StatusCode);
        Assert.Contains("3 user(s)", inUse.Message);
        Assert.Equal(["busy"], store.Deleted);
    }

    [Fact]
    public async Task DelegatedEditorCannotAddElevatedPermissionsEvenWhenHoldingThem()
    {
        var store = new StubRoleStore([new RoleDefinition(1, "helpdesk", ["identity.users.manage", "page.admin"], [])]);
        var editor = TestIdentity.User(2, "editor", null, [], ["page.admin", "identity.roles.manage", "identity.users.manage", "resources.admin"], []);

        foreach (var permission in new[] { "identity.roles.manage", "resources.admin" })
        {
            var error = await Assert.ThrowsAsync<RoleCommandException>(() => Commands(store).CreateAsync(
                editor, new RoleDefinitionInput("new-mods", ["page.admin", permission], []), CancellationToken.None));
            Assert.Equal(403, error.StatusCode);
            Assert.Equal("system.admin", error.Permission);
        }
        // An elevated permission the role already holds may stay while other grants change.
        Assert.True(await Commands(store).UpdateAsync(
            editor, "helpdesk", new RoleDefinitionInput("helpdesk", ["identity.users.manage"], []), CancellationToken.None));
    }

    private static RoleCommands Commands(StubRoleStore store) =>
        new(store, store, new SiteTypeQueries(new StubSiteTypeDirectory(["NOC", "SOC"])));

    private sealed class StubRoleStore(IReadOnlyList<RoleDefinition> roles) : IRoleDirectory, IRoleWriter
    {
        public RoleDeleteResult DeleteResult { get; init; } = new(RoleDeleteStatus.Deleted);
        public List<string> Deleted { get; } = [];
        public List<RoleDefinition> Created { get; } = [];
        public List<RoleDefinition> Updated { get; } = [];
        public int LastActorId { get; private set; }

        public Task<IReadOnlyList<RoleDefinition>> GetAllAsync(CancellationToken cancellationToken) =>
            Task.FromResult(roles);

        public Task<bool> CreateAsync(RoleDefinition role, int actorUserId, CancellationToken cancellationToken)
        {
            Created.Add(role);
            LastActorId = actorUserId;
            return Task.FromResult(true);
        }

        public Task<bool> UpdateAsync(RoleDefinition role, int actorUserId, CancellationToken cancellationToken)
        {
            Updated.Add(role);
            LastActorId = actorUserId;
            return Task.FromResult(true);
        }

        public Task<RoleDeleteResult> DeleteAsync(string name, int actorUserId, CancellationToken cancellationToken)
        {
            Deleted.Add(name);
            LastActorId = actorUserId;
            return Task.FromResult(DeleteResult);
        }
    }

    private sealed class StubSiteTypeDirectory(IReadOnlyList<string> siteTypes) : ISiteTypeDirectory
    {
        public Task<IReadOnlyList<string>> GetDatabaseSiteTypesAsync(CancellationToken cancellationToken) =>
            Task.FromResult(siteTypes);
    }
}
