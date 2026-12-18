using NocIfc.Tests;
using System.Security.Cryptography;
using System.Text;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class UserAdminCommandsTests
{
    [Fact]
    public async Task AdministratorCanCreateDisplayAccountWithHashedPassword()
    {
        var users = new StubUserAdminStore(null);
        var commands = new UserAdminCommands(users, new StubRoleDirectory([]), new StubPasswordHasher());

        var userId = await commands.CreateDisplayAccountAsync(
            TestIdentity.User(1, "admin", "admin", [], [], []),
            "wall-screen",
            "wall-screen-password-123",
            "viewer",
            "  HQ Wall Screen  ",
            CancellationToken.None);

        Assert.Equal(10, userId);
        Assert.Equal("hash:wall-screen-password-123", users.DisplayAccount?.PasswordHash);
        Assert.Equal("HQ Wall Screen", users.DisplayAccount?.FullName);
    }

    [Fact]
    public async Task DelegatedManagerCannotCreateDisplayAccountWithElevatedRole()
    {
        var users = new StubUserAdminStore(null);
        var roles = new StubRoleDirectory(
        [new RoleDefinition(1, "recovery-reviewer", ["identity.recovery.review"], [])]);
        var commands = new UserAdminCommands(users, roles, new StubPasswordHasher());

        var error = await Assert.ThrowsAsync<UserAdminCommandException>(() => commands.CreateDisplayAccountAsync(
            Manager(), "wall-screen", "wall-screen-password-123", "recovery-reviewer", "", CancellationToken.None));

        Assert.Equal(403, error.StatusCode);
        Assert.Equal("system.admin", error.Permission);
        Assert.Null(users.DisplayAccount);
    }

    [Fact]
    public async Task InvitationStoresOnlyHashedTokenAndNormalizesEmail()
    {
        var users = new StubUserAdminStore(null);
        var commands = new UserAdminCommands(users, new StubRoleDirectory([]), new StubPasswordHasher());

        var invitation = await commands.CreateInvitationAsync(
            TestIdentity.User(1, "admin", "admin", [], [], []),
            " bob ",
            " Bob.Example@example.com ",
            " analyst ",
            "admin",
            72,
            CancellationToken.None);

        Assert.Equal("bob", invitation.Username);
        Assert.Equal("Bob.Example@example.com", invitation.Email);
        Assert.Equal("analyst", invitation.Role);
        Assert.Equal(43, invitation.Token.Length);
        Assert.Equal(
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(invitation.Token))).ToLowerInvariant(),
            users.Invitation?.TokenHash);
        Assert.Equal("bob.example@example.com", users.Invitation?.NormalizedEmail);
    }

    [Fact]
    public async Task DelegatedManagerCannotInviteElevatedRoles()
    {
        var users = new StubUserAdminStore(null);
        var roles = new StubRoleDirectory(
        [new RoleDefinition(1, "recovery-reviewer", ["identity.recovery.review"], [])]);
        var commands = new UserAdminCommands(users, roles, new StubPasswordHasher());

        var error = await Assert.ThrowsAsync<UserAdminCommandException>(() => commands.CreateInvitationAsync(
            Manager(), "person", "person@example.com", "recovery-reviewer", "manager", 72, CancellationToken.None));

        Assert.Equal(403, error.StatusCode);
        Assert.Equal("system.admin", error.Permission);
        Assert.Null(users.Invitation);
    }

    [Fact]
    public async Task DelegatedManagersCannotMutateElevatedTargets()
    {
        var users = new StubUserAdminStore(new UserAdminTarget(8, "reviewer", ["recovery-reviewer"], "individual", null, false));
        var roles = new StubRoleDirectory(
        [
            new RoleDefinition(1, "recovery-reviewer", ["identity.recovery.review"], []),
            new RoleDefinition(2, "analyst", [], []),
        ]);
        var commands = new UserAdminCommands(users, roles, new StubPasswordHasher());

        var error = await Assert.ThrowsAsync<UserAdminCommandException>(() => commands.SetActiveAsync(
            Manager(), "reviewer", false, CancellationToken.None));

        Assert.Equal(403, error.StatusCode);
        Assert.Equal("action", error.Scope);
        Assert.Equal("system.admin", error.Permission);
        Assert.Equal(0, users.MutationCount);
    }

    [Fact]
    public async Task AdministratorRoleChangeDelegatesAtomicRevocationAndAuditToStore()
    {
        var target = new UserAdminTarget(8, "analyst", ["viewer"], "individual", null, false);
        var users = new StubUserAdminStore(target);
        var roles = new StubRoleDirectory(
        [
            new RoleDefinition(1, "administrator", ["system.admin"], []),
            new RoleDefinition(2, "viewer", [], []),
        ]);
        var commands = new UserAdminCommands(users, roles, new StubPasswordHasher());

        Assert.True(await commands.ChangeRoleAsync(
            TestIdentity.User(1, "admin", "admin", [], [], []),
            "analyst",
            "viewer",
            CancellationToken.None));

        Assert.Equal(target, users.RoleChange?.Target);
        Assert.Equal(new[] { "viewer" }, users.RoleChange?.Roles);
        Assert.Equal(1, users.RoleChange?.ActorId);
    }

    [Fact]
    public async Task DelegatedManagerCanEditManageableProfileAndChangeAccountType()
    {
        var target = new UserAdminTarget(8, "wall-screen", ["viewer"], "individual", null, false);
        var users = new StubUserAdminStore(target);
        var commands = new UserAdminCommands(users, new StubRoleDirectory([]), new StubPasswordHasher());

        Assert.True(await commands.UpdateIdentityAsync(
            Manager(), "wall-screen", " HQ Screen ", " AV Operator ", " 555-0100 ", CancellationToken.None));
        Assert.Equal(("HQ Screen", "AV Operator", "555-0100", 2), users.IdentityChange);
        Assert.Equal("display", await commands.SetAccountTypeAsync(
            Manager(), "wall-screen", " DISPLAY ", CancellationToken.None));
        Assert.Equal((target, "display", 2), users.AccountTypeChange);
    }

    [Fact]
    public async Task DelegatedManagerCannotAssistedResetIndividualAccount()
    {
        var target = new UserAdminTarget(8, "alice", ["analyst"], "individual", "alice@example.com", true);
        var users = new StubUserAdminStore(target);
        var commands = new UserAdminCommands(users, new StubRoleDirectory([]), new StubPasswordHasher());

        var error = await Assert.ThrowsAsync<UserAdminCommandException>(() => commands.AdministratorResetAsync(
            Manager(), "alice", "new-password-123", CancellationToken.None));

        Assert.Equal(403, error.StatusCode);
        Assert.Equal("identity.recovery.review", error.Permission);
        Assert.Equal(0, users.MutationCount);
    }

    [Fact]
    public async Task ReplaceRolesAssignsEveryRequestedRoleAndRejectsUnknownOnes()
    {
        var target = new UserAdminTarget(8, "analyst", ["analyst"], "individual", null, false);
        var users = new StubUserAdminStore(target);
        var roles = new StubRoleDirectory(
        [
            new RoleDefinition(2, "analyst", ["page.dashboards"], []),
            new RoleDefinition(3, "email-sender", ["page.operational-email", "email.operational.send"], []),
        ]);
        var commands = new UserAdminCommands(users, roles, new StubPasswordHasher());

        Assert.True(await commands.ReplaceRolesAsync(
            Manager(), "analyst", ["analyst", " email-sender ", "analyst"], CancellationToken.None));
        Assert.Equal(new[] { "analyst", "email-sender" }, users.RoleChange?.Roles);

        var unknown = await Assert.ThrowsAsync<UserAdminCommandException>(() => commands.ReplaceRolesAsync(
            Manager(), "analyst", ["missing"], CancellationToken.None));
        Assert.Equal(400, unknown.StatusCode);
    }

    [Fact]
    public async Task DelegatedManagerCannotAssignFullAdministrativeRole()
    {
        var users = new StubUserAdminStore(new UserAdminTarget(8, "bob", [], "individual", null, false));
        var roles = new StubRoleDirectory([new RoleDefinition(1, "superusers", ["system.admin"], [])]);
        var commands = new UserAdminCommands(users, roles, new StubPasswordHasher());

        var error = await Assert.ThrowsAsync<UserAdminCommandException>(() => commands.ReplaceRolesAsync(
            Manager(), "bob", ["superusers"], CancellationToken.None));

        Assert.Equal(403, error.StatusCode);
        Assert.Equal("system.admin", error.Permission);
        Assert.Equal(0, users.MutationCount);
    }

    private static readonly RoleDefinition[] AreaRoles =
    [
        new(1, "resource-admin", ["page.admin", "tab.admin.users", "resources.admin", "page.resources", "tab.resources.board", "resources.manage"], []),
        new(2, "resource-operator", ["page.resources", "tab.resources.board", "resources.manage"], []),
        new(3, "logbook-writer", ["page.shift-logbook", "logbook.entries.submit"], []),
        new(4, "mixed", ["page.resources", "page.shift-logbook"], []),
        new(5, "resource-planner", ["page.resources", "resources.settings.manage"], []),
        new(6, "user-admin", ["identity.users.manage"], []),
        new(7, "resource-site-ops", ["page.resources"], ["SOC"]),
    ];

    private static AuthenticatedUser ResourceModerator() => TestIdentity.User(3, "res-mod", null, [],
        ["page.admin", "tab.admin.users", "resources.admin", "page.resources", "tab.resources.board", "resources.manage"], ["NOC"]);

    [Fact]
    public async Task AreaModeratorAddsAndRemovesOwnAreaRolesAndLeavesOtherRolesAlone()
    {
        var users = new StubUserAdminStore(new UserAdminTarget(8, "bob", ["logbook-writer"], "individual", null, false));
        var commands = new UserAdminCommands(users, new StubRoleDirectory(AreaRoles), new StubPasswordHasher());

        Assert.True(await commands.ReplaceRolesAsync(ResourceModerator(), "bob", ["logbook-writer", "resource-operator"], CancellationToken.None));
        Assert.Equal(new[] { "logbook-writer", "resource-operator" }, users.RoleChange?.Roles);

        var removeOther = await Assert.ThrowsAsync<UserAdminCommandException>(() =>
            commands.ReplaceRolesAsync(ResourceModerator(), "bob", [], CancellationToken.None));
        Assert.Equal(403, removeOther.StatusCode);
    }

    [Theory]
    [InlineData("resource-admin", "system.admin")]      // its own moderator role: elevated
    [InlineData("user-admin", "system.admin")]          // another elevated role
    [InlineData("logbook-writer", "logbook.admin")]     // another area
    [InlineData("mixed", "identity.users.manage")]      // spans two areas
    [InlineData("resource-planner", "resources.admin")] // area permission the moderator does not hold
    [InlineData("resource-site-ops", "resources.admin")] // site type the moderator does not hold
    public async Task AreaModeratorCannotAssignRolesBeyondItsAreaAndAccess(string role, string permission)
    {
        var users = new StubUserAdminStore(new UserAdminTarget(8, "bob", [], "individual", null, false));
        var commands = new UserAdminCommands(users, new StubRoleDirectory(AreaRoles), new StubPasswordHasher());

        var error = await Assert.ThrowsAsync<UserAdminCommandException>(() =>
            commands.ReplaceRolesAsync(ResourceModerator(), "bob", [role], CancellationToken.None));

        Assert.Equal(403, error.StatusCode);
        Assert.Equal(permission, error.Permission);
        Assert.Equal(0, users.MutationCount);
    }

    [Fact]
    public async Task AreaModeratorAccountsAreProtectedFromUserAdministratorsAndOtherModerators()
    {
        var users = new StubUserAdminStore(new UserAdminTarget(8, "carol", ["resource-admin"], "individual", null, false));
        var commands = new UserAdminCommands(users, new StubRoleDirectory(AreaRoles), new StubPasswordHasher());

        foreach (var actor in new[] { Manager(), ResourceModerator() })
        {
            var error = await Assert.ThrowsAsync<UserAdminCommandException>(() =>
                commands.ReplaceRolesAsync(actor, "carol", ["resource-admin", "resource-operator"], CancellationToken.None));
            Assert.Equal("system.admin", error.Permission);
        }
        Assert.True(await commands.ReplaceRolesAsync(TestIdentity.Admin(), "carol", ["resource-operator"], CancellationToken.None));
    }

    [Fact]
    public async Task UserAdministratorStillCannotGrantUserAdministrator()
    {
        var users = new StubUserAdminStore(new UserAdminTarget(8, "bob", ["resource-operator"], "individual", null, false));
        var commands = new UserAdminCommands(users, new StubRoleDirectory(AreaRoles), new StubPasswordHasher());

        var error = await Assert.ThrowsAsync<UserAdminCommandException>(() =>
            commands.ReplaceRolesAsync(Manager(), "bob", ["resource-operator", "user-admin"], CancellationToken.None));
        Assert.Equal("system.admin", error.Permission);
        Assert.True(await commands.ReplaceRolesAsync(Manager(), "bob", ["logbook-writer"], CancellationToken.None));
    }

    private static AuthenticatedUser Manager() =>
        TestIdentity.User(2, "manager", "manager", ["page.admin"], ["identity.users.manage"], []);

    private sealed class StubRoleDirectory(IReadOnlyList<RoleDefinition> roles) : IRoleDirectory
    {
        public Task<IReadOnlyList<RoleDefinition>> GetAllAsync(CancellationToken cancellationToken) =>
            Task.FromResult(roles);
    }

    private sealed class StubPasswordHasher : IPasswordHasher
    {
        public string Hash(string password) => $"hash:{password}";
    }

    private sealed class StubUserAdminStore(UserAdminTarget? target) : IUserAdminStore
    {
        public int MutationCount { get; private set; }
        public (UserAdminTarget Target, IReadOnlyList<string> Roles, int ActorId)? RoleChange { get; private set; }
        public (string Username, string PasswordHash, string Role, string FullName)? DisplayAccount { get; private set; }
        public (string Username, string Email, string NormalizedEmail, string Role, string TokenHash, string CreatedBy, int TtlHours)? Invitation { get; private set; }
        public (string FullName, string JobTitle, string ContactInfo, int ActorId)? IdentityChange { get; private set; }
        public (UserAdminTarget Target, string AccountType, int ActorId)? AccountTypeChange { get; private set; }

        public Task<UserAdminTarget?> FindTargetAsync(string username, CancellationToken cancellationToken) =>
            Task.FromResult(target?.Username == username ? target : null);

        public Task<bool> ReplaceRolesAsync(
            UserAdminTarget user,
            IReadOnlyList<string> roles,
            int actorUserId,
            CancellationToken cancellationToken)
        {
            MutationCount++;
            RoleChange = (user, roles, actorUserId);
            return Task.FromResult(true);
        }

        public Task<bool> SetActiveAsync(
            UserAdminTarget user,
            bool isActive,
            int actorUserId,
            CancellationToken cancellationToken)
        {
            MutationCount++;
            return Task.FromResult(true);
        }

        public Task<bool> RevokeSessionsAsync(
            UserAdminTarget user,
            int actorUserId,
            CancellationToken cancellationToken)
        {
            MutationCount++;
            return Task.FromResult(true);
        }

        public Task<bool> AdministratorResetAsync(
            UserAdminTarget user,
            string passwordHash,
            int actorUserId,
            DateTime now,
            CancellationToken cancellationToken)
        {
            MutationCount++;
            return Task.FromResult(true);
        }

        public Task<bool> UpdateIdentityAsync(
            UserAdminTarget user,
            string fullName,
            string jobTitle,
            string contactInfo,
            int actorUserId,
            CancellationToken cancellationToken)
        {
            MutationCount++;
            IdentityChange = (fullName, jobTitle, contactInfo, actorUserId);
            return Task.FromResult(true);
        }

        public Task<bool> SetAccountTypeAsync(
            UserAdminTarget user,
            string accountType,
            int actorUserId,
            DateTime now,
            CancellationToken cancellationToken)
        {
            MutationCount++;
            AccountTypeChange = (user, accountType, actorUserId);
            return Task.FromResult(true);
        }

        public Task<DisplayAccountCreateResult> CreateDisplayAccountAsync(
            string username,
            string passwordHash,
            string role,
            string fullName,
            int actorUserId,
            DateTime now,
            CancellationToken cancellationToken)
        {
            DisplayAccount = (username, passwordHash, role, fullName);
            return Task.FromResult(new DisplayAccountCreateResult(DisplayAccountCreateStatus.Created, 10));
        }

        public Task<RegistrationInviteCreateResult> CreateRegistrationInviteAsync(
            string username,
            string email,
            string normalizedEmail,
            string role,
            string tokenHash,
            string createdBy,
            int ttlHours,
            DateTime now,
            CancellationToken cancellationToken)
        {
            Invitation = (username, email, normalizedEmail, role, tokenHash, createdBy, ttlHours);
            return Task.FromResult(new RegistrationInviteCreateResult(
                RegistrationInviteCreateStatus.Created, 1, now.AddHours(ttlHours)));
        }

        public Task<IReadOnlyList<PendingRegistrationInvite>> GetPendingInvitationsAsync(
            DateTime now,
            CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<PendingRegistrationInvite>>([]);

        public Task<bool> RevokeInvitationAsync(
            int inviteId,
            int actorUserId,
            DateTime now,
            CancellationToken cancellationToken) => Task.FromResult(true);

        public Task<string?> GetPublicAppUrlAsync(CancellationToken cancellationToken) =>
            Task.FromResult<string?>("https://app.example.com");
    }
}
