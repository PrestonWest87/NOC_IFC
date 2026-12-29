using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddInfrastructureMops : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "infrastructure_mops",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    work_orders = table.Column<string>(type: "VARCHAR(500)", nullable: false),
                    summary = table.Column<string>(type: "VARCHAR(1000)", nullable: false),
                    level = table.Column<string>(type: "VARCHAR(10)", nullable: false),
                    mop_date = table.Column<string>(type: "DATE", nullable: false),
                    description = table.Column<string>(type: "TEXT", nullable: false),
                    created_by = table.Column<string>(type: "VARCHAR(150)", nullable: false),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    source_email_id = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_infrastructure_mops", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_mops_mop_date",
                table: "infrastructure_mops",
                column: "mop_date");

            migrationBuilder.CreateIndex(
                name: "ix_infrastructure_mops_source_email_id",
                table: "infrastructure_mops",
                column: "source_email_id",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "infrastructure_mops");
        }
    }
}
