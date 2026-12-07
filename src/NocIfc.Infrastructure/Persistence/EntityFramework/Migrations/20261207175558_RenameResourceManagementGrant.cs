using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class RenameResourceManagementGrant : Migration
    {
        // The "Resource Management" page was renamed "Resource Allocation" in the permission catalog. Rename the grant
        // inside roles.allowed_pages so roles keep page access, keeping array order and never listing the page twice.
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder) =>
            migrationBuilder.Sql(RenamePage("Resource Management", "Resource Allocation"));

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder) =>
            migrationBuilder.Sql(RenamePage("Resource Allocation", "Resource Management"));

        private static string RenamePage(string from, string to) => $"""
            UPDATE roles SET allowed_pages = (
                SELECT json_group_array(CASE WHEN page.value = '{from}' THEN '{to}' ELSE page.value END)
                FROM (
                    SELECT value FROM json_each(roles.allowed_pages)
                    WHERE NOT (value = '{from}' AND EXISTS (SELECT 1 FROM json_each(roles.allowed_pages) WHERE value = '{to}'))
                    ORDER BY key
                ) AS page)
            WHERE json_valid(allowed_pages)
              AND json_type(allowed_pages) = 'array'
              AND EXISTS (SELECT 1 FROM json_each(roles.allowed_pages) WHERE value = '{from}');
            """;
    }
}
