using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations;

[DbContext(typeof(NocIfcDbContext))]
[Migration("20261228120000_AddLlmThinkingMode")]
public sealed class AddLlmThinkingMode : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "llm_enable_thinking",
            table: "system_config",
            type: "BOOLEAN",
            nullable: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "llm_enable_thinking",
            table: "system_config");
    }
}
