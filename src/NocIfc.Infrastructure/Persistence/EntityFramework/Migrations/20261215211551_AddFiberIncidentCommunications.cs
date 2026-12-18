using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddFiberIncidentCommunications : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "fiber_incident_communications",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    created_by = table.Column<int>(type: "INTEGER", nullable: false),
                    created_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    subject = table.Column<string>(type: "VARCHAR(250)", nullable: false),
                    body = table.Column<string>(type: "TEXT", nullable: false),
                    recipient_snapshot_json = table.Column<string>(type: "TEXT", nullable: false),
                    state = table.Column<string>(type: "VARCHAR(16)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_communications", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_communications_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_communication_deliveries",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    communication_id = table.Column<int>(type: "INTEGER", nullable: false),
                    company = table.Column<string>(type: "VARCHAR(200)", nullable: true),
                    recipient_snapshot_json = table.Column<string>(type: "TEXT", nullable: false),
                    operational_email_id = table.Column<int>(type: "INTEGER", nullable: true),
                    delivery_id = table.Column<int>(type: "INTEGER", nullable: true),
                    status = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    sent_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    failure_detail = table.Column<string>(type: "VARCHAR(1000)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_communication_deliveries", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_communication_deliveries_fiber_incident_communications_communication_id",
                        column: x => x.communication_id,
                        principalTable: "fiber_incident_communications",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_communication_deliveries_communication",
                table: "fiber_incident_communication_deliveries",
                column: "communication_id");

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_communications_incident_created",
                table: "fiber_incident_communications",
                columns: new[] { "incident_id", "created_at_utc" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "fiber_incident_communication_deliveries");

            migrationBuilder.DropTable(
                name: "fiber_incident_communications");
        }
    }
}
