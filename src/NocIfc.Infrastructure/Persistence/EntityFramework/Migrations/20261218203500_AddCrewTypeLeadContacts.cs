using Microsoft.EntityFrameworkCore.Migrations;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations;

public partial class AddCrewTypeLeadContacts : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "lead_name",
            table: "fiber_incident_crew_types",
            type: "VARCHAR(128)",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "phone",
            table: "fiber_incident_crew_types",
            type: "VARCHAR(64)",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "email",
            table: "fiber_incident_crew_types",
            type: "VARCHAR(254)",
            nullable: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(name: "lead_name", table: "fiber_incident_crew_types");
        migrationBuilder.DropColumn(name: "phone", table: "fiber_incident_crew_types");
        migrationBuilder.DropColumn(name: "email", table: "fiber_incident_crew_types");
    }
}
