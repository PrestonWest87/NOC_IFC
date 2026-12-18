using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <summary>
    /// Keeps existing roles' access after the permissions audit follow-up. Resource Allocation gained four tab
    /// permissions, granted to every role with the page; saving and deleting library reports moved from
    /// reports.dispatch to reports.library.manage; and asset reads, backup routes, and the AIOps danger-zone
    /// routes now also check their Administration page and tab, granted to the roles holding the matching area
    /// permission. Literal IDs on purpose: a later catalog change must not alter what this migration did.
    /// </summary>
    public partial class GrantRbacFollowUpPermissions : Migration
    {
        private static readonly string[] ResourceTabs =
            ["tab.resources.board", "tab.resources.brief", "tab.resources.equipment", "tab.resources.personnel"];

        private static readonly (string Holding, string Granted)[] Grants =
        [
            .. ResourceTabs.Select(tab => ("page.resources", tab)),
            ("reports.dispatch", "reports.library.manage"),
            ("settings.assets.manage", "page.admin"),
            ("settings.assets.manage", "tab.admin.assets"),
            ("backup.manage", "page.admin"),
            ("backup.manage", "tab.admin.backup"),
        ];

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            foreach (var (holding, granted) in Grants)
            {
                migrationBuilder.Sql($"""
                    INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
                    SELECT role_id, '{granted}' FROM role_permissions WHERE permission_id = '{holding}';
                    """);
            }
            // The two AIOps clear actions moved from the AIOps page to Administration; only roles that could
            // already reach them (the clear permission plus the Danger zone tab) get the page.
            migrationBuilder.Sql("""
                INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
                SELECT role_id, 'page.admin' FROM role_permissions WHERE permission_id = 'aiops.data.clear'
                  AND role_id IN (SELECT role_id FROM role_permissions WHERE permission_id = 'tab.admin.danger');
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder) =>
            // Only the IDs this release introduced are removed; page and tab grants may predate it, so they stay.
            migrationBuilder.Sql($"""
                DELETE FROM role_permissions WHERE permission_id IN ('{string.Join("', '", ResourceTabs.Append("reports.library.manage"))}');
                """);
    }
}
