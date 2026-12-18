using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class FiberNetworkDatabaseSettings : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "fiber_network_database_config_json",
                table: "system_config",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "fiber_network_database_password",
                table: "system_config",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "fiber_network_database_tables_json",
                table: "system_config",
                type: "TEXT",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "fiber_network_database_config_json",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "fiber_network_database_password",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "fiber_network_database_tables_json",
                table: "system_config");
        }
    }
}
