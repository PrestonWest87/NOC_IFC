using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class FiberIncidentCrewGroups : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "fiber_incident_companies",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    name = table.Column<string>(type: "VARCHAR(128)", nullable: false, collation: "NOCASE"),
                    created_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    created_by = table.Column<int>(type: "INTEGER", nullable: true),
                    updated_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_by = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_companies", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_crew_types",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    company_id = table.Column<int>(type: "INTEGER", nullable: false),
                    name = table.Column<string>(type: "VARCHAR(128)", nullable: false, collation: "NOCASE"),
                    created_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    created_by = table.Column<int>(type: "INTEGER", nullable: true),
                    updated_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_by = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_crew_types", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_crew_types_fiber_incident_companies_company_id",
                        column: x => x.company_id,
                        principalTable: "fiber_incident_companies",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_crew_groups",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    crew_type_id = table.Column<int>(type: "INTEGER", nullable: false),
                    company_name_snapshot = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    crew_type_name_snapshot = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    crew_count = table.Column<int>(type: "INTEGER", nullable: false),
                    lead_names_json = table.Column<string>(type: "TEXT", nullable: false),
                    dispatched_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    on_site_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    work_started_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    work_completed_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    released_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    created_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    created_by = table.Column<int>(type: "INTEGER", nullable: true),
                    updated_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_by = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_crew_groups", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_crew_groups_fiber_incident_crew_types_crew_type_id",
                        column: x => x.crew_type_id,
                        principalTable: "fiber_incident_crew_types",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_fiber_incident_crew_groups_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ux_fiber_incident_companies_name",
                table: "fiber_incident_companies",
                column: "name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_crew_groups_crew_type_id",
                table: "fiber_incident_crew_groups",
                column: "crew_type_id");

            migrationBuilder.CreateIndex(
                name: "ux_fiber_incident_crew_groups_incident_type",
                table: "fiber_incident_crew_groups",
                columns: new[] { "incident_id", "crew_type_id" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_fiber_incident_crew_types_company_name",
                table: "fiber_incident_crew_types",
                columns: new[] { "company_id", "name" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "fiber_incident_crew_groups");

            migrationBuilder.DropTable(
                name: "fiber_incident_crew_types");

            migrationBuilder.DropTable(
                name: "fiber_incident_companies");
        }
    }
}
