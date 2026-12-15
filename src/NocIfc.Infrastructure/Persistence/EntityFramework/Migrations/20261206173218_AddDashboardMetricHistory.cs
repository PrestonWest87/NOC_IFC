using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddDashboardMetricHistory : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "dashboard_metric_history",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    recorded_hour = table.Column<string>(type: "DATETIME", nullable: false),
                    rss_count = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0"),
                    cve_count = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0"),
                    hazard_count = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0"),
                    cloud_count = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_dashboard_metric_history", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_dashboard_metric_history_recorded_hour",
                table: "dashboard_metric_history",
                column: "recorded_hour",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "dashboard_metric_history");
        }
    }
}
