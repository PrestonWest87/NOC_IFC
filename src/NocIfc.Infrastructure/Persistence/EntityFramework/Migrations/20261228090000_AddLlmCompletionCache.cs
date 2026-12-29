using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations;

[DbContext(typeof(NocIfcDbContext))]
[Migration("20261228090000_AddLlmCompletionCache")]
public sealed class AddLlmCompletionCache : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            CREATE TABLE IF NOT EXISTS llm_completion_cache (
                fingerprint TEXT NOT NULL PRIMARY KEY CHECK (length(fingerprint) = 64),
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                completion_text TEXT NOT NULL,
                finish_reason TEXT NULL,
                created_at_utc TEXT NOT NULL,
                expires_at_utc TEXT NOT NULL
            );
            """);
        migrationBuilder.Sql("""
            CREATE INDEX IF NOT EXISTS ix_llm_completion_cache_expires_at_utc
            ON llm_completion_cache (expires_at_utc);
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("DROP TABLE IF EXISTS llm_completion_cache;");
    }
}
