using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class ExpandPersonnelStatusConstraint : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_personnel_status",
                table: "personnel");

            migrationBuilder.AddCheckConstraint(
                name: "ck_personnel_status",
                table: "personnel",
                sql: "status IN ('AVAILABLE', 'ON_SITE', 'EN_ROUTE', 'RETURNING', 'COMMITTED', 'OFF_DUTY')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_personnel_status",
                table: "personnel");

            migrationBuilder.Sql("UPDATE personnel SET status = 'ON_SITE' WHERE status = 'COMMITTED';");

            migrationBuilder.AddCheckConstraint(
                name: "ck_personnel_status",
                table: "personnel",
                sql: "status IN ('AVAILABLE', 'ON_SITE', 'EN_ROUTE', 'RETURNING', 'OFF_DUTY')");
        }
    }
}
