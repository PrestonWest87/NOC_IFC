using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <summary>
    /// Adds the latest AI-generated incident brief (Markdown) and its generation time to fiber incidents. Additive:
    /// existing incidents have no brief until one is generated.
    /// </summary>
    public partial class AddFiberIncidentAiBrief : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ai_brief",
                table: "fiber_incidents",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ai_brief_generated_at_utc",
                table: "fiber_incidents",
                type: "DATETIME",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ai_brief",
                table: "fiber_incidents");

            migrationBuilder.DropColumn(
                name: "ai_brief_generated_at_utc",
                table: "fiber_incidents");
        }
    }
}
