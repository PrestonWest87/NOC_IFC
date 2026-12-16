using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <summary>
    /// Adds the operator's comment to Resource Allocation site statuses. Equipment status is now derived on every read,
    /// so rows the old equipment recompute wrote (no operator recorded) are removed; otherwise they would read as an
    /// operator's status. Nothing is lost: the previous release also ignored those rows and derived the status on read.
    /// </summary>
    public partial class AddResourceSiteStatusNote : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "note",
                table: "resource_site_statuses",
                type: "VARCHAR(500)",
                nullable: true);

            migrationBuilder.Sql("DELETE FROM resource_site_statuses WHERE updated_by IS NULL;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "note",
                table: "resource_site_statuses");
        }
    }
}
