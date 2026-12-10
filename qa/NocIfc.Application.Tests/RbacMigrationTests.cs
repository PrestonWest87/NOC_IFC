using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using Xunit;

namespace NocIfc.Application.Tests;

// ConvertToRoleBasedAccess must leave every user's allowed operations and site scope exactly as the
// legacy session resolver computed them (SC-001), on both an EF database and a Python-era database.
public sealed class RbacMigrationTests : IDisposable
{
    private const string PreRbacMigration = "20261208190148_AddUserFavorites";
    private const string AllPermissions = "*";
    private readonly string _directory = Directory.CreateTempSubdirectory("nocifc-rbac-").FullName;

    // Roles: id, name, allowed_pages, allowed_actions, allowed_site_types (raw stored JSON).
    private static readonly (int Id, string Name, string? Pages, string? Actions, string? SiteTypes)[] Roles =
    [
        (1, "admin", """["Global Dashboards"]""", "[]", "[]"),
        (2, "analyst", """["Global Dashboards","Operational Email"]""",
            """["Action: Pin Articles","Tab: Dashboards -> Operational","Action: Train ML Model"]""", """["NOC","SOC"]"""),
        (3, "custom", """["Resource Management"]""", """["Global Dashboards","Action: Generate Reports"]""", """["NOC"]"""),
        (4, "Administrator", "[]", "[]", "[]"),
        (5, "broken", """[1,"Global Dashboards"]""", "not json", null),
        (6, "nullish", null, null, """["Field Office"]"""),
    ];

    // Users: id, username, role, is_active.
    private static readonly (int Id, string Name, string? Role, int Active)[] Users =
    [
        (1, "alice", "analyst", 1),
        (2, "root", "admin", 1),
        (3, "boss", "Admin", 1),
        (4, "blank", "", 1),
        (5, "unset", null, 1),
        (6, "orphan", "ghost", 1),
        (7, "carol", "custom", 1),
        (8, "adm2", "Administrator", 1),
        (9, "bent", "broken", 1),
        (10, "retired-admin", "admin", 0),
        (11, "cased", "Analyst", 1),
        (12, "nulls", "nullish", 1),
    ];

    [Fact]
    public void ConversionPreservesEveryUsersAccessOnAnEfDatabase()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate(PreRbacMigration);
        }
        AssertConversionPreservesAccess(path);
    }

    [Fact]
    public void ConversionPreservesEveryUsersAccessOnAnAdoptedPythonEraDatabase()
    {
        var path = NewPath();
        TestDatabases.CreateBaseline(path);
        Execute(path, "DROP TABLE __EFMigrationsHistory; DROP TABLE IF EXISTS __EFMigrationsLock; "
                      + "CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL, CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)); "
                      + $"INSERT INTO alembic_version VALUES ('{DatabaseMigrator.AdoptedAlembicRevision}');");
        AssertConversionPreservesAccess(path);
    }

    [Fact]
    public void OperationalEmailPageGrantsSendAndScheduleAndLegacyColumnsAreGone()
    {
        var path = SeededLegacyDatabase();

        DatabaseMigrator.Migrate(path);

        var analyst = Strings(path, "SELECT permission_id FROM role_permissions WHERE role_id = 2");
        Assert.Contains("page.operational-email", analyst);
        Assert.Contains("email.operational.send", analyst);
        Assert.Contains("email.operational.schedule", analyst);
        Assert.DoesNotContain(analyst, permission => permission.Contains("Train", StringComparison.Ordinal));
        Assert.Empty(Strings(path, "SELECT name FROM pragma_table_info('roles') WHERE name LIKE 'allowed_%'"));
        Assert.Empty(Strings(path, "SELECT name FROM pragma_table_info('users') WHERE name = 'role'"));
        Assert.Equal("admin", Assert.Single(Strings(path, "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = 3")));
    }

    [Fact]
    public void PreflightStopsOnAnUnmappedStringAndChangesNothing()
    {
        var path = SeededLegacyDatabase();
        Execute(path, """UPDATE roles SET allowed_actions = '["Action: Bogus Grant"]' WHERE id = 3""");

        var error = Assert.Throws<InvalidOperationException>(() => DatabaseMigrator.Migrate(path));

        Assert.Contains("'Action: Bogus Grant'", error.Message);
        Assert.Contains("no changes were made", error.Message);
        AssertStillPreRbac(path);
    }

    [Fact]
    public void PreflightStopsWhenNoActiveAdministratorWouldRemain()
    {
        var path = SeededLegacyDatabase();
        Execute(path, "UPDATE users SET role = 'analyst' WHERE lower(role) IN ('admin', 'administrator') AND is_active = 1");

        var error = Assert.Throws<InvalidOperationException>(() => DatabaseMigrator.Migrate(path));

        Assert.Contains("full administrative access", error.Message);
        AssertStillPreRbac(path);
    }

    [Fact]
    public void FreshDatabaseSeedsIdBasedRolesAndAssignsTheBootstrapAdministratorIdempotently()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("bootstrap-password-123", null, false), NullLogger.Instance);
        }
        var counts = Strings(path, "SELECT (SELECT count(*) FROM roles) || '/' || (SELECT count(*) FROM role_permissions) || '/' || (SELECT count(*) FROM user_roles)");
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("bootstrap-password-123", null, false), NullLogger.Instance);
        }

        Assert.Equal(counts, Strings(path, "SELECT (SELECT count(*) FROM roles) || '/' || (SELECT count(*) FROM role_permissions) || '/' || (SELECT count(*) FROM user_roles)"));
        Assert.Equal([EffectiveAccess.SystemAdmin], Strings(path, "SELECT rp.permission_id FROM role_permissions rp JOIN roles r ON r.id = rp.role_id WHERE r.name = 'admin'"));
        Assert.Equal(["admin"], Strings(path, "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id JOIN users u ON u.id = ur.user_id WHERE u.username = 'admin'"));
        var analyst = Strings(path, "SELECT rp.permission_id FROM role_permissions rp JOIN roles r ON r.id = rp.role_id WHERE r.name = 'analyst'");
        Assert.All(analyst, permission => Assert.True(PermissionCatalog.ContainsId(permission), permission));
        Assert.DoesNotContain("page.operational-email", analyst);
        Assert.DoesNotContain("page.admin", analyst);
        Assert.Contains("aiops.alerts.acknowledge", analyst);
        Assert.Equal(
            ["identity.recovery-email.approve", "identity.recovery.review", "identity.users.manage", "page.admin", "tab.admin.users"],
            Strings(path, "SELECT rp.permission_id FROM role_permissions rp JOIN roles r ON r.id = rp.role_id WHERE r.name = 'user-admin' ORDER BY 1"));
    }

    private void AssertConversionPreservesAccess(string path)
    {
        SeedLegacyRows(path);
        var expected = LegacyAccess(path);

        DatabaseMigrator.Migrate(path);
        var actual = ConvertedAccess(path);

        Assert.Equal(expected.Keys.Order(), actual.Keys.Order());
        foreach (var (user, access) in expected)
        {
            Assert.True(access.Permissions.SetEquals(actual[user].Permissions),
                $"{user}: expected [{string.Join(", ", access.Permissions.Order())}] but got [{string.Join(", ", actual[user].Permissions.Order())}]");
            Assert.True(access.SiteTypes.SetEquals(actual[user].SiteTypes), $"{user}: site types differ");
        }
        Assert.Equal([AllPermissions], expected["boss"].Permissions);
        Assert.Empty(expected["blank"].Permissions);
        Assert.Empty(expected["bent"].Permissions);
    }

    // The legacy session resolver: exact role-name join, administrator decided by the (empty->analyst)
    // role name case-insensitively, lists that fail string[] deserialization treated as empty.
    // What GrantRbacFollowUpPermissions adds after the conversion, so routes that gained a page, tab, or library check
    // keep every role's access. Each test user holds one role, so per-user and per-role grants agree.
    private static void AddFollowUpGrants(HashSet<string> permissions)
    {
        (string Holding, string Granted)[] grants =
        [
            ("page.resources", "tab.resources.board"), ("page.resources", "tab.resources.brief"),
            ("page.resources", "tab.resources.equipment"), ("page.resources", "tab.resources.personnel"),
            ("reports.dispatch", "reports.library.manage"),
            ("settings.assets.manage", "page.admin"), ("settings.assets.manage", "tab.admin.assets"),
            ("backup.manage", "page.admin"), ("backup.manage", "tab.admin.backup"),
        ];
        var held = permissions.ToArray();
        foreach (var (holding, granted) in grants)
        {
            if (held.Contains(holding)) permissions.Add(granted);
        }
        if (held.Contains("aiops.data.clear") && held.Contains("tab.admin.danger")) permissions.Add("page.admin");
    }

    private static Dictionary<string, (HashSet<string> Permissions, HashSet<string> SiteTypes)> LegacyAccess(string path)
    {
        var roles = Rows(path, "SELECT name, allowed_pages, allowed_actions, allowed_site_types FROM roles")
            .ToDictionary(row => (string)row[0]!, row => (Pages: List(row[1]), Actions: List(row[2]), SiteTypes: List(row[3])));
        var mapped = RbacLegacyPermissionMap.Rows;
        var result = new Dictionary<string, (HashSet<string>, HashSet<string>)>();
        foreach (var row in Rows(path, "SELECT username, role FROM users"))
        {
            var role = row[1] as string;
            var effectiveName = string.IsNullOrEmpty(role) ? "analyst" : role;
            if (RbacLegacyPermissionMap.AdministratorRoleNames.Contains(effectiveName.ToLowerInvariant()))
            {
                result[(string)row[0]!] = ([AllPermissions], [AllPermissions]);
                continue;
            }
            var grants = role is not null && roles.TryGetValue(role, out var definition) ? definition : ([], [], []);
            var permissions = mapped
                .Where(m => grants.Pages.Contains(m.LegacyKey) && !IsActionKey(m.LegacyKey)
                            || grants.Actions.Contains(m.LegacyKey) && IsActionKey(m.LegacyKey))
                .Select(m => m.PermissionId)
                .ToHashSet(StringComparer.Ordinal);
            AddFollowUpGrants(permissions);
            result[(string)row[0]!] = (permissions, grants.SiteTypes.ToHashSet(StringComparer.Ordinal));
        }
        return result;
    }

    private static Dictionary<string, (HashSet<string> Permissions, HashSet<string> SiteTypes)> ConvertedAccess(string path)
    {
        var result = new Dictionary<string, (HashSet<string>, HashSet<string>)>();
        foreach (var row in Rows(path, "SELECT id, username FROM users"))
        {
            var id = Convert.ToInt64(row[0]);
            var permissions = Strings(path, $"SELECT DISTINCT rp.permission_id FROM user_roles ur JOIN role_permissions rp ON rp.role_id = ur.role_id WHERE ur.user_id = {id}").ToHashSet(StringComparer.Ordinal);
            var siteTypes = Strings(path, $"SELECT DISTINCT rs.site_type FROM user_roles ur JOIN role_site_types rs ON rs.role_id = ur.role_id WHERE ur.user_id = {id}").ToHashSet(StringComparer.Ordinal);
            result[(string)row[1]!] = permissions.Contains(EffectiveAccess.SystemAdmin)
                ? ([AllPermissions], [AllPermissions])
                : (permissions, siteTypes);
        }
        return result;
    }

    private string SeededLegacyDatabase()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate(PreRbacMigration);
        }
        SeedLegacyRows(path);
        return path;
    }

    private static void SeedLegacyRows(string path)
    {
        using var connection = Open(path);
        foreach (var role in Roles)
        {
            using var command = connection.CreateCommand();
            command.CommandText = "INSERT INTO roles (id, name, allowed_pages, allowed_actions, allowed_site_types) VALUES ($id, $name, $pages, $actions, $sites)";
            command.Parameters.AddWithValue("$id", role.Id);
            command.Parameters.AddWithValue("$name", role.Name);
            command.Parameters.AddWithValue("$pages", (object?)role.Pages ?? DBNull.Value);
            command.Parameters.AddWithValue("$actions", (object?)role.Actions ?? DBNull.Value);
            command.Parameters.AddWithValue("$sites", (object?)role.SiteTypes ?? DBNull.Value);
            command.ExecuteNonQuery();
        }
        foreach (var user in Users)
        {
            using var command = connection.CreateCommand();
            command.CommandText = """
                INSERT INTO users (id, username, role, is_active, account_type, created_at)
                VALUES ($id, $name, $role, $active, 'individual', '2026-12-01 00:00:00.000000')
                """;
            command.Parameters.AddWithValue("$id", user.Id);
            command.Parameters.AddWithValue("$name", user.Name);
            command.Parameters.AddWithValue("$role", (object?)user.Role ?? DBNull.Value);
            command.Parameters.AddWithValue("$active", user.Active);
            command.ExecuteNonQuery();
        }
    }

    private static void AssertStillPreRbac(string path)
    {
        Assert.Equal(3, Strings(path, "SELECT name FROM pragma_table_info('roles') WHERE name LIKE 'allowed_%'").Count);
        Assert.Empty(Strings(path, "SELECT name FROM sqlite_master WHERE name IN ('role_permissions', 'user_roles', 'role_site_types')"));
        Assert.Equal(PreRbacMigration, Strings(path, "SELECT MigrationId FROM __EFMigrationsHistory ORDER BY MigrationId DESC LIMIT 1").Single());
    }

    private static bool IsActionKey(string key) =>
        key.StartsWith("Action: ", StringComparison.Ordinal) || key.StartsWith("Tab: ", StringComparison.Ordinal);

    private static IReadOnlyList<string> List(object? value)
    {
        if (value is not string json) return [];
        try
        {
            return JsonSerializer.Deserialize<string[]>(json) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static List<object?[]> Rows(string path, string sql)
    {
        using var connection = Open(path);
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        using var reader = command.ExecuteReader();
        var rows = new List<object?[]>();
        while (reader.Read())
        {
            var row = new object?[reader.FieldCount];
            for (var i = 0; i < row.Length; i++) row[i] = reader.IsDBNull(i) ? null : reader.GetValue(i);
            rows.Add(row);
        }
        return rows;
    }

    private static List<string> Strings(string path, string sql) =>
        Rows(path, sql).Select(row => Convert.ToString(row[0])!).ToList();

    private static void Execute(string path, string sql)
    {
        using var connection = Open(path);
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static SqliteConnection Open(string path)
    {
        var connection = new SqliteConnection($"Data Source={path};Pooling=False");
        connection.Open();
        return connection;
    }

    private string NewPath() => Path.Combine(_directory, $"{Guid.NewGuid():N}.db");

    public void Dispose() => Directory.Delete(_directory, recursive: true);
}
