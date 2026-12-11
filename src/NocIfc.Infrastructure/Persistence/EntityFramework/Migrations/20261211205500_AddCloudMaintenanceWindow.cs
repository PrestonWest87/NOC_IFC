using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddCloudMaintenanceWindow : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "is_maintenance",
                table: "cloud_outages",
                type: "BOOLEAN",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "window_end",
                table: "cloud_outages",
                type: "DATETIME",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "window_start",
                table: "cloud_outages",
                type: "DATETIME",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "is_maintenance",
                table: "cloud_outages");

            migrationBuilder.DropColumn(
                name: "window_end",
                table: "cloud_outages");

            migrationBuilder.DropColumn(
                name: "window_start",
                table: "cloud_outages");
        }
    }
}
