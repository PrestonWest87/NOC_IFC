using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations;

[DbContext(typeof(NocIfcDbContext))]
[Migration("20261228140000_AddBriefLlmThinkingOverrides")]
public sealed class AddBriefLlmThinkingOverrides : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "llm_global_brief_enable_thinking",
            table: "system_config",
            type: "BOOLEAN",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "llm_internal_brief_enable_thinking",
            table: "system_config",
            type: "BOOLEAN",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "llm_regional_weather_brief_enable_thinking",
            table: "system_config",
            type: "BOOLEAN",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "llm_resource_brief_enable_thinking",
            table: "system_config",
            type: "BOOLEAN",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "llm_unified_brief_enable_thinking",
            table: "system_config",
            type: "BOOLEAN",
            nullable: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN llm_global_brief_enable_thinking;");
        migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN llm_internal_brief_enable_thinking;");
        migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN llm_regional_weather_brief_enable_thinking;");
        migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN llm_resource_brief_enable_thinking;");
        migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN llm_unified_brief_enable_thinking;");
    }
}
