using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddResourceManagement : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "personnel",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    name = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    contact = table.Column<string>(type: "VARCHAR(255)", nullable: false),
                    status = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    site_kind = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    site_id = table.Column<int>(type: "INTEGER", nullable: true),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_by = table.Column<string>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_personnel", x => x.id);
                    table.CheckConstraint("ck_personnel_site_kind", "site_kind IN ('CAMPUS', 'SITE')");
                    table.CheckConstraint("ck_personnel_site_target", "(site_kind = 'SITE') = (site_id IS NOT NULL)");
                    table.CheckConstraint("ck_personnel_status", "status IN ('AVAILABLE', 'ON_SITE', 'EN_ROUTE', 'RETURNING', 'OFF_DUTY')");
                    table.ForeignKey(
                        name: "FK_personnel_monitored_locations_site_id",
                        column: x => x.site_id,
                        principalTable: "monitored_locations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "equipment",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    name = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    category = table.Column<string>(type: "VARCHAR(32)", nullable: false),
                    status = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    status_description = table.Column<string>(type: "TEXT", nullable: false),
                    location_kind = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    site_id = table.Column<int>(type: "INTEGER", nullable: true),
                    tech_id = table.Column<int>(type: "INTEGER", nullable: true),
                    offsite_custodian = table.Column<string>(type: "VARCHAR(255)", nullable: true),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_by = table.Column<string>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_equipment", x => x.id);
                    table.CheckConstraint("ck_equipment_category", "category IN ('MOBILE_GENERATOR', 'STATIC_GENERATOR', 'REPLACEMENT_EQUIPMENT')");
                    table.CheckConstraint("ck_equipment_deployed_location", "status <> 'DEPLOYED' OR location_kind IN ('SITE', 'TECH')");
                    table.CheckConstraint("ck_equipment_location_kind", "location_kind IN ('CAMPUS', 'SITE', 'TECH', 'OFFSITE')");
                    table.CheckConstraint("ck_equipment_location_target", "(location_kind = 'SITE') = (site_id IS NOT NULL) AND (location_kind = 'TECH') = (tech_id IS NOT NULL) AND (location_kind = 'OFFSITE') = (offsite_custodian IS NOT NULL)");
                    table.CheckConstraint("ck_equipment_maintenance_location", "status <> 'MAINTENANCE' OR location_kind IN ('CAMPUS', 'OFFSITE')");
                    table.CheckConstraint("ck_equipment_status", "status IN ('READY', 'NOT_READY', 'DEPLOYED', 'MAINTENANCE')");
                    table.ForeignKey(
                        name: "FK_equipment_monitored_locations_site_id",
                        column: x => x.site_id,
                        principalTable: "monitored_locations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_equipment_personnel_tech_id",
                        column: x => x.tech_id,
                        principalTable: "personnel",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "ix_equipment_site_id",
                table: "equipment",
                column: "site_id");

            migrationBuilder.CreateIndex(
                name: "ix_equipment_tech_id",
                table: "equipment",
                column: "tech_id");

            migrationBuilder.CreateIndex(
                name: "ix_personnel_site_id",
                table: "personnel",
                column: "site_id");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "equipment");

            migrationBuilder.DropTable(
                name: "personnel");
        }
    }
}
