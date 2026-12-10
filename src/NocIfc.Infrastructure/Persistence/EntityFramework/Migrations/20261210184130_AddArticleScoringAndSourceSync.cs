using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddArticleScoringAndSourceSync : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "scoring_details_json",
                table: "internal_risk_snapshots",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "reliability_tier",
                table: "feed_sources",
                type: "TEXT",
                nullable: false,
                defaultValue: "unknown");

            migrationBuilder.AddColumn<double>(
                name: "legacy_score",
                table: "articles",
                type: "FLOAT",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "manual_score_boost",
                table: "articles",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<string>(
                name: "score_assessed_at",
                table: "articles",
                type: "DATETIME",
                nullable: true);

            migrationBuilder.AddColumn<double>(
                name: "score_base",
                table: "articles",
                type: "FLOAT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "score_details_json",
                table: "articles",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "score_method_version",
                table: "articles",
                type: "INTEGER",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "score_status",
                table: "articles",
                type: "TEXT",
                nullable: false,
                defaultValue: "legacy");

            migrationBuilder.Sql("UPDATE articles SET legacy_score = score WHERE legacy_score IS NULL AND score IS NOT NULL");

            migrationBuilder.CreateTable(
                name: "threat_source_sync_state",
                columns: table => new
                {
                    source_key = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    source_kind = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                    last_attempt_at = table.Column<string>(type: "DATETIME", nullable: false),
                    last_success_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_failure_kind = table.Column<string>(type: "TEXT", maxLength: 16, nullable: true),
                    last_http_status = table.Column<int>(type: "INTEGER", nullable: true),
                    last_duration_ms = table.Column<int>(type: "INTEGER", nullable: true),
                    items_seen = table.Column<int>(type: "INTEGER", nullable: true),
                    items_added = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_threat_source_sync_state", x => x.source_key);
                    table.CheckConstraint("ck_threat_source_sync_state_duration", "last_duration_ms IS NULL OR last_duration_ms >= 0");
                    table.CheckConstraint("ck_threat_source_sync_state_failure_kind", "last_failure_kind IS NULL OR last_failure_kind IN ('timeout', 'transport', 'http', 'parse', 'provider')");
                    table.CheckConstraint("ck_threat_source_sync_state_http_status", "last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599");
                    table.CheckConstraint("ck_threat_source_sync_state_items_added", "items_added IS NULL OR items_added >= 0");
                    table.CheckConstraint("ck_threat_source_sync_state_items_seen", "items_seen IS NULL OR items_seen >= 0");
                    table.CheckConstraint("ck_threat_source_sync_state_source_key", "length(source_key) BETWEEN 1 AND 128");
                    table.CheckConstraint("ck_threat_source_sync_state_source_kind", "source_kind IN ('rss_feed', 'cisa_kev', 'crime')");
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "threat_source_sync_state");

            migrationBuilder.DropColumn(
                name: "scoring_details_json",
                table: "internal_risk_snapshots");

            migrationBuilder.DropColumn(
                name: "reliability_tier",
                table: "feed_sources");

            migrationBuilder.DropColumn(
                name: "legacy_score",
                table: "articles");

            migrationBuilder.DropColumn(
                name: "manual_score_boost",
                table: "articles");

            migrationBuilder.DropColumn(
                name: "score_assessed_at",
                table: "articles");

            migrationBuilder.DropColumn(
                name: "score_base",
                table: "articles");

            migrationBuilder.DropColumn(
                name: "score_details_json",
                table: "articles");

            migrationBuilder.DropColumn(
                name: "score_method_version",
                table: "articles");

            migrationBuilder.DropColumn(
                name: "score_status",
                table: "articles");
        }
    }
}
