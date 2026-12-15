using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class ReplacePersonnelStatuses : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_personnel_status",
                table: "personnel");

            migrationBuilder.Sql("""
                UPDATE personnel SET status = CASE status
                    WHEN 'ON_SITE' THEN 'COMMITTED'
                    WHEN 'RETURNING' THEN 'AVAILABLE'
                    ELSE status END
                WHERE status IN ('ON_SITE', 'RETURNING');
                """);

            migrationBuilder.AddCheckConstraint(
                name: "ck_personnel_status",
                table: "personnel",
                sql: "status IN ('AVAILABLE', 'EN_ROUTE', 'COMMITTED', 'OFF_DUTY')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_personnel_status",
                table: "personnel");

            migrationBuilder.AddCheckConstraint(
                name: "ck_personnel_status",
                table: "personnel",
                sql: "status IN ('AVAILABLE', 'ON_SITE', 'EN_ROUTE', 'RETURNING', 'COMMITTED', 'OFF_DUTY')");
        }
    }
}
