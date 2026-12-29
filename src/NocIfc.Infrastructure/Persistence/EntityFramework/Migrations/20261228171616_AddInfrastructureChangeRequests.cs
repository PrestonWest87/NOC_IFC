using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddInfrastructureChangeRequests : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "infrastructure_change_requests",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    display_id = table.Column<string>(type: "VARCHAR(15)", nullable: false),
                    summary = table.Column<string>(type: "TEXT", nullable: false),
                    status = table.Column<string>(type: "VARCHAR(100)", nullable: false),
                    risk_level = table.Column<int>(type: "INTEGER", nullable: false),
                    start_at = table.Column<string>(type: "DATETIME", nullable: true),
                    end_at = table.Column<string>(type: "DATETIME", nullable: true),
                    imported_at = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_infrastructure_change_requests", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_change_requests_display_id",
                table: "infrastructure_change_requests",
                column: "display_id",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "infrastructure_change_requests");
        }
    }
}
