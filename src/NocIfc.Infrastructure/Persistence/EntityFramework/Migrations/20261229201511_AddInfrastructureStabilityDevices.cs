using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddInfrastructureStabilityDevices : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ix_infrastructure_stability_metric_sampled_at",
                table: "infrastructure_stability");

            migrationBuilder.AddColumn<int>(
                name: "device_id",
                table: "infrastructure_stability",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "infrastructure_stability_devices",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    metric = table.Column<string>(type: "VARCHAR(32)", nullable: false),
                    node = table.Column<string>(type: "VARCHAR(255)", nullable: false),
                    @interface = table.Column<string>(name: "interface", type: "VARCHAR(255)", nullable: false),
                    description = table.Column<string>(type: "VARCHAR(255)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_infrastructure_stability_devices", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_stability_device_id_sampled_at",
                table: "infrastructure_stability",
                columns: new[] { "device_id", "sampled_at" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_stability_sampled_at",
                table: "infrastructure_stability",
                column: "sampled_at");

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_stability_devices_metric_node_interface",
                table: "infrastructure_stability_devices",
                columns: new[] { "metric", "node", "interface" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_stability_devices_node",
                table: "infrastructure_stability_devices",
                column: "node");

            migrationBuilder.AddForeignKey(
                name: "FK_infrastructure_stability_infrastructure_stability_devices_device_id",
                table: "infrastructure_stability",
                column: "device_id",
                principalTable: "infrastructure_stability_devices",
                principalColumn: "id",
                onDelete: ReferentialAction.Cascade);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Per-device samples cannot fit the restored one-row-per-metric-and-hour index.
            migrationBuilder.Sql("DELETE FROM infrastructure_stability WHERE device_id IS NOT NULL;");

            migrationBuilder.DropForeignKey(
                name: "FK_infrastructure_stability_infrastructure_stability_devices_device_id",
                table: "infrastructure_stability");

            migrationBuilder.DropTable(
                name: "infrastructure_stability_devices");

            migrationBuilder.DropIndex(
                name: "ix_infrastructure_stability_device_id_sampled_at",
                table: "infrastructure_stability");

            migrationBuilder.DropIndex(
                name: "ix_infrastructure_stability_sampled_at",
                table: "infrastructure_stability");

            migrationBuilder.DropColumn(
                name: "device_id",
                table: "infrastructure_stability");

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_stability_metric_sampled_at",
                table: "infrastructure_stability",
                columns: new[] { "metric", "sampled_at" },
                unique: true);
        }
    }
}
