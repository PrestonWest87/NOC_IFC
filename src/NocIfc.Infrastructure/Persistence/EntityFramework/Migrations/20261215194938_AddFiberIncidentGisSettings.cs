using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddFiberIncidentGisSettings : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "gis_credential_json",
                table: "system_config",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "gis_links_json",
                table: "system_config",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "updated_at_utc",
                table: "system_config",
                type: "DATETIME",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "updated_by",
                table: "system_config",
                type: "VARCHAR",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "gis_credential_json",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "gis_links_json",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "updated_at_utc",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "updated_by",
                table: "system_config");
        }
    }
}
