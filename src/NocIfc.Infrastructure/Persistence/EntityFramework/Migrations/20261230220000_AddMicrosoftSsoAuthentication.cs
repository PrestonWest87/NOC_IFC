using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations;

[DbContext(typeof(NocIfcDbContext))]
[Migration("20261230220000_AddMicrosoftSsoAuthentication")]
public sealed class AddMicrosoftSsoAuthentication : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            CREATE TABLE microsoft_sso_identities (
                user_id INTEGER NOT NULL PRIMARY KEY,
                tenant_id TEXT NOT NULL CHECK (length(tenant_id) = 36),
                object_id TEXT NOT NULL CHECK (length(object_id) = 36),
                linked_at TEXT NOT NULL,
                CONSTRAINT fk_microsoft_sso_identities_users_user_id
                    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
            CREATE UNIQUE INDEX ux_microsoft_sso_identities_tenant_object
                ON microsoft_sso_identities (tenant_id, object_id);

            CREATE TABLE microsoft_sso_flows (
                code_hash TEXT NOT NULL PRIMARY KEY CHECK (length(code_hash) = 64),
                binding_hash TEXT NOT NULL CHECK (length(binding_hash) = 64),
                tenant_id TEXT NOT NULL CHECK (length(tenant_id) = 36),
                object_id TEXT NOT NULL CHECK (length(object_id) = 36),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL CHECK (expires_at > created_at),
                consumed_at TEXT NULL,
                failed_link_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_link_attempts >= 0)
            );
            CREATE INDEX ix_microsoft_sso_flows_expires_at
                ON microsoft_sso_flows (expires_at);

            CREATE TABLE microsoft_sso_settings (
                id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                tenant_id TEXT NOT NULL,
                client_id TEXT NOT NULL,
                client_secret TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder) =>
        throw new NotSupportedException(
            "Microsoft SSO identity links and sign-in flows are forward-only. Restore a verified pre-migration backup to roll back.");
}
