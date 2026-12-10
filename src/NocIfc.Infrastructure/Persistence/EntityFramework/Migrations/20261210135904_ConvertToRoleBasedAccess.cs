using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class ConvertToRoleBasedAccess : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "role_permissions",
                columns: table => new
                {
                    role_id = table.Column<int>(type: "INTEGER", nullable: false),
                    permission_id = table.Column<string>(type: "VARCHAR(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_role_permissions", x => new { x.role_id, x.permission_id });
                    table.ForeignKey(
                        name: "FK_role_permissions_roles_role_id",
                        column: x => x.role_id,
                        principalTable: "roles",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "role_site_types",
                columns: table => new
                {
                    role_id = table.Column<int>(type: "INTEGER", nullable: false),
                    site_type = table.Column<string>(type: "VARCHAR", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_role_site_types", x => new { x.role_id, x.site_type });
                    table.ForeignKey(
                        name: "FK_role_site_types_roles_role_id",
                        column: x => x.role_id,
                        principalTable: "roles",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "user_roles",
                columns: table => new
                {
                    user_id = table.Column<int>(type: "INTEGER", nullable: false),
                    role_id = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_user_roles", x => new { x.user_id, x.role_id });
                    table.ForeignKey(
                        name: "FK_user_roles_roles_role_id",
                        column: x => x.role_id,
                        principalTable: "roles",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_user_roles_users_user_id",
                        column: x => x.user_id,
                        principalTable: "users",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ix_role_permissions_permission_id",
                table: "role_permissions",
                column: "permission_id");

            migrationBuilder.CreateIndex(
                name: "ix_user_roles_role_id",
                table: "user_roles",
                column: "role_id");

            migrationBuilder.Sql(ConversionSql());

            // Native DROP COLUMN, not EF's table rebuild: the rebuild recreates users/roles from the model,
            // which would lose server defaults (users.clock_24h DEFAULT 0) that only earlier migrations declare.
            migrationBuilder.DropIndex(
                name: "ix_users_role",
                table: "users");
            migrationBuilder.Sql("ALTER TABLE users DROP COLUMN role;");
            migrationBuilder.Sql("ALTER TABLE roles DROP COLUMN allowed_actions;");
            migrationBuilder.Sql("ALTER TABLE roles DROP COLUMN allowed_pages;");
            migrationBuilder.Sql("ALTER TABLE roles DROP COLUMN allowed_site_types;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder) =>
            throw new NotSupportedException(
                "ConvertToRoleBasedAccess is forward-only. Roll back by restoring the database file or backup taken before the upgrade.");

        // Converts legacy JSON grant lists and the per-user role name using the frozen
        // RbacLegacyPermissionMap. DatabaseMigrator runs a preflight first that aborts on unmapped strings
        // or a missing administrator. Reads only lists the legacy reader accepted (valid JSON arrays of
        // strings), keeps page keys and action/tab keys in their own columns, and reproduces the legacy
        // session resolver: exact role-name join, administrator decided by role name (case-insensitive).
        private static string ConversionSql()
        {
            static string Strings(string column) => $"""
                CASE WHEN json_valid(r.{column}) THEN
                    CASE WHEN json_type(r.{column}) = 'array' THEN
                        CASE WHEN NOT EXISTS (SELECT 1 FROM json_each(r.{column}) WHERE type <> 'text') THEN r.{column} ELSE '[]' END
                    ELSE '[]' END
                ELSE '[]' END
                """;
            var adminNames = RbacLegacyPermissionMap.ToSqlList(RbacLegacyPermissionMap.AdministratorRoleNames);
            return $"""
                CREATE TEMP TABLE rbac_legacy_map (legacy_key TEXT NOT NULL, permission_id TEXT NOT NULL);
                INSERT INTO rbac_legacy_map (legacy_key, permission_id) VALUES
                {RbacLegacyPermissionMap.ToSqlValues()};

                INSERT INTO roles (name)
                SELECT 'admin'
                WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = 'admin')
                  AND EXISTS (
                    SELECT 1 FROM users AS u
                    WHERE lower(u.role) IN ({adminNames})
                      AND NOT EXISTS (SELECT 1 FROM roles AS x WHERE x.name = u.role));

                INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
                SELECT r.id, m.permission_id
                FROM roles AS r, json_each({Strings("allowed_pages")}) AS j
                JOIN rbac_legacy_map AS m ON m.legacy_key = j.value
                WHERE m.legacy_key NOT LIKE 'Action: %' AND m.legacy_key NOT LIKE 'Tab: %';

                INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
                SELECT r.id, m.permission_id
                FROM roles AS r, json_each({Strings("allowed_actions")}) AS j
                JOIN rbac_legacy_map AS m ON m.legacy_key = j.value
                WHERE m.legacy_key LIKE 'Action: %' OR m.legacy_key LIKE 'Tab: %';

                INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
                SELECT id, 'system.admin' FROM roles WHERE lower(name) IN ({adminNames});

                INSERT OR IGNORE INTO role_site_types (role_id, site_type)
                SELECT r.id, j.value FROM roles AS r, json_each({Strings("allowed_site_types")}) AS j;

                INSERT OR IGNORE INTO user_roles (user_id, role_id)
                SELECT u.id, r.id FROM users AS u JOIN roles AS r ON r.name = u.role;

                INSERT OR IGNORE INTO user_roles (user_id, role_id)
                SELECT u.id, r.id FROM users AS u JOIN roles AS r ON r.name = 'admin'
                WHERE lower(u.role) IN ({adminNames})
                  AND NOT EXISTS (SELECT 1 FROM roles AS x WHERE x.name = u.role);

                DROP TABLE rbac_legacy_map;
                """;
        }
    }
}
