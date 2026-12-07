using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddEquipmentFailedUnavailable : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_status",
                table: "equipment");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_status",
                table: "equipment",
                sql: "status IN ('READY', 'DEPLOYED', 'MAINTENANCE', 'FAILED', 'UNAVAILABLE')");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_unavailable_location",
                table: "equipment",
                sql: "status <> 'UNAVAILABLE' OR location_kind = 'OFFSITE'");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Narrowing the CHECK rebuilds the table, so convert the new statuses first, as RemoveEquipmentNotReady did:
            // home base, offsite (every UNAVAILABLE row), or permanently installed → MAINTENANCE; site or tech → DEPLOYED.
            migrationBuilder.Sql("""
                UPDATE equipment SET status = CASE
                    WHEN location_kind IN ('CAMPUS', 'OFFSITE') OR is_permanent = 1 THEN 'MAINTENANCE'
                    ELSE 'DEPLOYED' END
                WHERE status IN ('FAILED', 'UNAVAILABLE');
                """);

            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_status",
                table: "equipment");

            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_unavailable_location",
                table: "equipment");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_status",
                table: "equipment",
                sql: "status IN ('READY', 'DEPLOYED', 'MAINTENANCE')");
        }
    }
}
