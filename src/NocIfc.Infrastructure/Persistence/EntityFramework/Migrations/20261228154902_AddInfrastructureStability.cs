using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddInfrastructureStability : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "infrastructure_stability",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    metric = table.Column<string>(type: "VARCHAR(32)", nullable: false),
                    sampled_at = table.Column<string>(type: "DATETIME", nullable: false),
                    availability = table.Column<double>(type: "FLOAT", nullable: false),
                    response_time_ms = table.Column<double>(type: "FLOAT", nullable: true),
                    packet_loss = table.Column<double>(type: "FLOAT", nullable: true),
                    percent_down = table.Column<double>(type: "FLOAT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_infrastructure_stability", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_stability_metric_sampled_at",
                table: "infrastructure_stability",
                columns: new[] { "metric", "sampled_at" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "infrastructure_stability");
        }
    }
}
