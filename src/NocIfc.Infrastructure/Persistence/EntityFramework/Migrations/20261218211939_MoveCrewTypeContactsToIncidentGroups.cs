using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class MoveCrewTypeContactsToIncidentGroups : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "email",
                table: "fiber_incident_crew_groups",
                type: "VARCHAR(254)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "lead_name",
                table: "fiber_incident_crew_groups",
                type: "VARCHAR(128)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "phone",
                table: "fiber_incident_crew_groups",
                type: "VARCHAR(64)",
                nullable: true);

            migrationBuilder.Sql("""
                UPDATE fiber_incident_crew_groups
                SET lead_name = (
                        SELECT lead_name FROM fiber_incident_crew_types
                        WHERE id = fiber_incident_crew_groups.crew_type_id
                    ),
                    phone = (
                        SELECT phone FROM fiber_incident_crew_types
                        WHERE id = fiber_incident_crew_groups.crew_type_id
                    ),
                    email = (
                        SELECT email FROM fiber_incident_crew_types
                        WHERE id = fiber_incident_crew_groups.crew_type_id
                    )
                WHERE EXISTS (
                    SELECT 1 FROM fiber_incident_crew_types
                    WHERE id = fiber_incident_crew_groups.crew_type_id
                );
                """);

            migrationBuilder.Sql("ALTER TABLE fiber_incident_crew_types DROP COLUMN lead_name;");
            migrationBuilder.Sql("ALTER TABLE fiber_incident_crew_types DROP COLUMN phone;");
            migrationBuilder.Sql("ALTER TABLE fiber_incident_crew_types DROP COLUMN email;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            throw new NotSupportedException(
                "Crew contacts are incident-specific after migration. Restore a pre-migration backup to roll back.");
        }
    }
}
