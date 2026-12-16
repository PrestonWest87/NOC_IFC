using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddFiberIncidentArtifacts : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "fiber_incident_artifacts",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    type = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    status = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    media_type = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    filename = table.Column<string>(type: "VARCHAR(255)", nullable: false),
                    content_bytes = table.Column<byte[]>(type: "BLOB", nullable: true),
                    byte_count = table.Column<long>(type: "INTEGER", nullable: true),
                    sha256 = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    generated_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    source_revision = table.Column<string>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_artifacts", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_artifacts_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ux_fiber_incident_artifacts_incident_type",
                table: "fiber_incident_artifacts",
                columns: new[] { "incident_id", "type" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "fiber_incident_artifacts");
        }
    }
}
