using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations;

[DbContext(typeof(NocIfcDbContext))]
[Migration("20261228130000_AddRemotePersonnelSiteKind")]
public sealed class AddRemotePersonnelSiteKind : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        RebuildPersonnelTable(migrationBuilder, allowRemote: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        RebuildPersonnelTable(migrationBuilder, allowRemote: false);
    }

    private static void RebuildPersonnelTable(MigrationBuilder migrationBuilder, bool allowRemote)
    {
        var siteKindConstraint = allowRemote
            ? "site_kind IN ('CAMPUS', 'SITE', 'REMOTE')"
            : "site_kind IN ('CAMPUS', 'SITE')";
        var siteKindValue = allowRemote
            ? "site_kind"
            : "CASE WHEN site_kind = 'REMOTE' THEN 'CAMPUS' ELSE site_kind END";

        // SQLite cannot alter a CHECK constraint. Disable FK enforcement outside the transaction while
        // rebuilding the parent table so equipment.tech_id continues to reference the replacement.
        migrationBuilder.Sql("PRAGMA foreign_keys = OFF;", suppressTransaction: true);
        migrationBuilder.Sql($"""
            CREATE TABLE personnel_remote_new (
                id INTEGER NOT NULL CONSTRAINT PK_personnel PRIMARY KEY AUTOINCREMENT,
                name VARCHAR(128) NOT NULL,
                email VARCHAR(254) NULL,
                phone VARCHAR(64) NULL,
                status VARCHAR(16) NOT NULL,
                site_kind VARCHAR(16) NOT NULL,
                site_id INTEGER NULL,
                off_duty_until DATETIME NULL,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL,
                updated_by VARCHAR NULL,
                CONSTRAINT ck_personnel_site_kind CHECK ({siteKindConstraint}),
                CONSTRAINT ck_personnel_site_target CHECK ((site_kind = 'SITE') = (site_id IS NOT NULL)),
                CONSTRAINT ck_personnel_status CHECK (status IN ('AVAILABLE', 'EN_ROUTE', 'COMMITTED', 'OFF_DUTY')),
                CONSTRAINT FK_personnel_monitored_locations_site_id
                    FOREIGN KEY (site_id) REFERENCES monitored_locations (id) ON DELETE RESTRICT
            );
            INSERT INTO personnel_remote_new
                (id, name, email, phone, status, site_kind, site_id, off_duty_until, created_at, updated_at, updated_by)
            SELECT
                id, name, email, phone, status, {siteKindValue}, site_id, off_duty_until, created_at, updated_at, updated_by
            FROM personnel;
            DROP TABLE personnel;
            ALTER TABLE personnel_remote_new RENAME TO personnel;
            CREATE INDEX ix_personnel_site_id ON personnel (site_id);
            """);
        migrationBuilder.Sql("PRAGMA foreign_keys = ON;", suppressTransaction: true);
    }
}
