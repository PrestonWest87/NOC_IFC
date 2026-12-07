using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddResourceSiteStatus : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "resource_site_statuses",
                columns: table => new
                {
                    site_id = table.Column<int>(type: "INTEGER", nullable: false),
                    status = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_by = table.Column<string>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_resource_site_statuses", x => x.site_id);
                    table.CheckConstraint("ck_resource_site_statuses_status", "status IN ('DOWN', 'GOOD', 'DEGRADED')");
                    table.ForeignKey(
                        name: "FK_resource_site_statuses_monitored_locations_site_id",
                        column: x => x.site_id,
                        principalTable: "monitored_locations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "resource_site_statuses");
        }
    }
}
