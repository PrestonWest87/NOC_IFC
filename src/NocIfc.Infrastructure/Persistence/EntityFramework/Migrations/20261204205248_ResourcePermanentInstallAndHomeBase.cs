using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class ResourcePermanentInstallAndHomeBase : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_maintenance_location",
                table: "equipment");

            migrationBuilder.AddColumn<int>(
                name: "resource_home_base_site_id",
                table: "system_config",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "is_permanent",
                table: "equipment",
                type: "BOOLEAN",
                nullable: false,
                defaultValueSql: "0");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_maintenance_location",
                table: "equipment",
                sql: "status <> 'MAINTENANCE' OR location_kind IN ('CAMPUS', 'OFFSITE') OR is_permanent = 1");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_permanent_site",
                table: "equipment",
                sql: "is_permanent = 0 OR location_kind = 'SITE'");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_maintenance_location",
                table: "equipment");

            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_permanent_site",
                table: "equipment");

            migrationBuilder.DropColumn(
                name: "resource_home_base_site_id",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "is_permanent",
                table: "equipment");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_maintenance_location",
                table: "equipment",
                sql: "status <> 'MAINTENANCE' OR location_kind IN ('CAMPUS', 'OFFSITE')");
        }
    }
}
