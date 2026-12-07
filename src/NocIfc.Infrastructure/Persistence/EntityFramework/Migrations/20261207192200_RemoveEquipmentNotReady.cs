using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class RemoveEquipmentNotReady : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // NOT_READY goes away: equipment that is not ready is either deployed or in maintenance. Rows at a site or with a
            // tech become DEPLOYED; rows at the home base, offsite, or permanently installed become MAINTENANCE. Both satisfy
            // the existing location CHECKs. Runs before the CHECK change, whose table rebuild copies the converted rows.
            migrationBuilder.Sql("""
                UPDATE equipment SET status = CASE
                    WHEN location_kind IN ('CAMPUS', 'OFFSITE') OR is_permanent = 1 THEN 'MAINTENANCE'
                    ELSE 'DEPLOYED' END
                WHERE status = 'NOT_READY';
                """);

            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_status",
                table: "equipment");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_status",
                table: "equipment",
                sql: "status IN ('READY', 'DEPLOYED', 'MAINTENANCE')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Converted rows stay DEPLOYED or MAINTENANCE; only the allowed values widen again.
            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_status",
                table: "equipment");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_status",
                table: "equipment",
                sql: "status IN ('READY', 'NOT_READY', 'DEPLOYED', 'MAINTENANCE')");
        }
    }
}
