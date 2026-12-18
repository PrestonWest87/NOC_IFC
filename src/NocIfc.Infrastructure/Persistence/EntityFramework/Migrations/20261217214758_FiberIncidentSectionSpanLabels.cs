using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class FiberIncidentSectionSpanLabels : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "section",
                table: "fiber_incident_sections",
                type: "VARCHAR(128)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "span_number",
                table: "fiber_incident_sections",
                type: "VARCHAR(128)",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "section",
                table: "fiber_incident_sections");

            migrationBuilder.DropColumn(
                name: "span_number",
                table: "fiber_incident_sections");
        }
    }
}
