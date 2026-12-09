using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddAlertTriggerDaily : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "alert_trigger_daily",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    trigger_date = table.Column<string>(type: "DATETIME", nullable: false),
                    node_name = table.Column<string>(type: "TEXT", nullable: false, defaultValueSql: "''"),
                    site = table.Column<string>(type: "TEXT", nullable: false, defaultValueSql: "''"),
                    device_type = table.Column<string>(type: "TEXT", nullable: true),
                    trigger_count = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0"),
                    last_triggered_at = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_alert_trigger_daily", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_alert_trigger_daily_date_node_site",
                table: "alert_trigger_daily",
                columns: new[] { "trigger_date", "node_name", "site" },
                unique: true);

            // Backfill from retained alerts: every row is one trigger, because resolutions update rows rather than insert them.
            migrationBuilder.Sql("""
                INSERT INTO alert_trigger_daily (trigger_date, node_name, site, device_type, trigger_count, last_triggered_at)
                SELECT substr(received_at, 1, 10) || ' 00:00:00.000000', COALESCE(node_name, ''), COALESCE(mapped_location, ''),
                       MAX(device_type), COUNT(*), MAX(received_at)
                FROM solarwinds_alerts
                WHERE received_at IS NOT NULL
                GROUP BY substr(received_at, 1, 10), COALESCE(node_name, ''), COALESCE(mapped_location, '');
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "alert_trigger_daily");
        }
    }
}
