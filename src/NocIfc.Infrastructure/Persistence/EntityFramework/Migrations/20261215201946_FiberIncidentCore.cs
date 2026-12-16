using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class FiberIncidentCore : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "fiber_incident_crew_identities",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    crew_type = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    company_name = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    crew_name = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    lead_name = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    email = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    phone = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    created_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    created_by = table.Column<int>(type: "INTEGER", nullable: true),
                    updated_at_utc = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_crew_identities", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incidents",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    status = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    started_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    a_location = table.Column<string>(type: "VARCHAR(255)", nullable: false),
                    z_location = table.Column<string>(type: "VARCHAR(255)", nullable: false),
                    start_splice_id = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    end_splice_id = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    on_site_contact_name = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    on_site_contact_phone = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    on_site_contact_email = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    route_state = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    route_retrieved_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    route_source_revision = table.Column<string>(type: "VARCHAR", nullable: true),
                    closure_reason = table.Column<string>(type: "VARCHAR(2000)", nullable: true),
                    closure_brief = table.Column<string>(type: "VARCHAR(20000)", nullable: true),
                    closure_brief_generated_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    created_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    created_by = table.Column<int>(type: "INTEGER", nullable: true),
                    updated_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    closed_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    closed_by = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incidents", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_circuits",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    source_directory_id = table.Column<int>(type: "INTEGER", nullable: true),
                    circuit_network_order_id = table.Column<string>(type: "VARCHAR(200)", nullable: false),
                    company = table.Column<string>(type: "VARCHAR(200)", nullable: false),
                    a_location = table.Column<string>(type: "VARCHAR(250)", nullable: false),
                    z_location = table.Column<string>(type: "VARCHAR(250)", nullable: false),
                    display_order = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_circuits", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_circuits_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_crews",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    crew_identity_id = table.Column<int>(type: "INTEGER", nullable: false),
                    crew_type = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    company_name = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    crew_name = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    lead_name = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    email = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    phone = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    dispatched_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    on_site_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    work_started_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    work_completed_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    created_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    created_by = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_crews", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_crews_fiber_incident_crew_identities_crew_identity_id",
                        column: x => x.crew_identity_id,
                        principalTable: "fiber_incident_crew_identities",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_fiber_incident_crews_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_routes",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    kind = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    start_splice_id = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    end_splice_id = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    route_state = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    retrieved_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    source_revision = table.Column<string>(type: "VARCHAR", nullable: true),
                    source_link_id = table.Column<string>(type: "VARCHAR", nullable: true),
                    source_link_name_snapshot = table.Column<string>(type: "VARCHAR(255)", nullable: true),
                    total_measured_length_m = table.Column<double>(type: "FLOAT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_routes", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_routes_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_sections",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    gis_span_id = table.Column<string>(type: "VARCHAR", nullable: false),
                    name = table.Column<string>(type: "VARCHAR(255)", nullable: false),
                    from_node_id = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    to_node_id = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    geometry_geojson = table.Column<string>(type: "TEXT", nullable: false),
                    measured_length_m = table.Column<double>(type: "FLOAT", nullable: true),
                    restoration_state = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    restored_at_utc = table.Column<string>(type: "DATETIME", nullable: true),
                    restored_by = table.Column<int>(type: "INTEGER", nullable: true),
                    source_revision = table.Column<string>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_sections", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_sections_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_timeline",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    event_type = table.Column<string>(type: "VARCHAR(32)", nullable: false),
                    body = table.Column<string>(type: "TEXT", nullable: true),
                    event_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    recorded_at_utc = table.Column<string>(type: "DATETIME", nullable: false),
                    actor_user_id = table.Column<int>(type: "INTEGER", nullable: true),
                    actor_display_name = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    crew_assignment_id = table.Column<int>(type: "INTEGER", nullable: true),
                    section_id = table.Column<int>(type: "INTEGER", nullable: true),
                    communication_id = table.Column<int>(type: "INTEGER", nullable: true),
                    route_snapshot_id = table.Column<int>(type: "INTEGER", nullable: true),
                    range_start_splice_id = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    range_end_splice_id = table.Column<string>(type: "VARCHAR(128)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_timeline", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_timeline_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_route_points",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    route_snapshot_id = table.Column<int>(type: "INTEGER", nullable: false),
                    incident_id = table.Column<int>(type: "INTEGER", nullable: false),
                    gis_feature_id = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    kind = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    name = table.Column<string>(type: "VARCHAR(255)", nullable: false),
                    on_span_id = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    sequence = table.Column<int>(type: "INTEGER", nullable: true),
                    geometry_geojson = table.Column<string>(type: "TEXT", nullable: false),
                    source_revision = table.Column<string>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_route_points", x => x.id);
                    table.ForeignKey(
                        name: "FK_fiber_incident_route_points_fiber_incident_routes_route_snapshot_id",
                        column: x => x.route_snapshot_id,
                        principalTable: "fiber_incident_routes",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_fiber_incident_route_points_fiber_incidents_incident_id",
                        column: x => x.incident_id,
                        principalTable: "fiber_incidents",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "fiber_incident_route_spans",
                columns: table => new
                {
                    route_snapshot_id = table.Column<int>(type: "INTEGER", nullable: false),
                    incident_section_id = table.Column<int>(type: "INTEGER", nullable: false),
                    sequence = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_incident_route_spans", x => new { x.route_snapshot_id, x.incident_section_id });
                    table.ForeignKey(
                        name: "FK_fiber_incident_route_spans_fiber_incident_routes_route_snapshot_id",
                        column: x => x.route_snapshot_id,
                        principalTable: "fiber_incident_routes",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_fiber_incident_route_spans_fiber_incident_sections_incident_section_id",
                        column: x => x.incident_section_id,
                        principalTable: "fiber_incident_sections",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_circuits_order",
                table: "fiber_incident_circuits",
                columns: new[] { "incident_id", "display_order" });

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_crew_identities_type",
                table: "fiber_incident_crew_identities",
                column: "crew_type");

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_crews_crew_identity_id",
                table: "fiber_incident_crews",
                column: "crew_identity_id");

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_crews_incident_id",
                table: "fiber_incident_crews",
                column: "incident_id");

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_route_points_order",
                table: "fiber_incident_route_points",
                columns: new[] { "route_snapshot_id", "sequence" });

            migrationBuilder.CreateIndex(
                name: "ux_fiber_incident_route_spans_sequence",
                table: "fiber_incident_route_spans",
                columns: new[] { "route_snapshot_id", "sequence" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_routes_incident_kind",
                table: "fiber_incident_routes",
                columns: new[] { "incident_id", "kind" });

            migrationBuilder.CreateIndex(
                name: "ux_fiber_incident_sections_incident_span",
                table: "fiber_incident_sections",
                columns: new[] { "incident_id", "gis_span_id" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incident_timeline_incident_event",
                table: "fiber_incident_timeline",
                columns: new[] { "incident_id", "event_at_utc" });

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incidents_closed_at_utc",
                table: "fiber_incidents",
                column: "closed_at_utc");

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incidents_started_at_utc",
                table: "fiber_incidents",
                column: "started_at_utc");

            migrationBuilder.CreateIndex(
                name: "ix_fiber_incidents_status",
                table: "fiber_incidents",
                column: "status");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "fiber_incident_circuits");

            migrationBuilder.DropTable(
                name: "fiber_incident_crews");

            migrationBuilder.DropTable(
                name: "fiber_incident_route_points");

            migrationBuilder.DropTable(
                name: "fiber_incident_route_spans");

            migrationBuilder.DropTable(
                name: "fiber_incident_timeline");

            migrationBuilder.DropTable(
                name: "fiber_incident_crew_identities");

            migrationBuilder.DropTable(
                name: "fiber_incident_routes");

            migrationBuilder.DropTable(
                name: "fiber_incident_sections");

            migrationBuilder.DropTable(
                name: "fiber_incidents");
        }
    }
}
