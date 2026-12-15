using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class AddEquipmentCategories : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_equipment_category",
                table: "equipment");

            migrationBuilder.CreateTable(
                name: "equipment_categories",
                columns: table => new
                {
                    key = table.Column<string>(type: "VARCHAR(32)", nullable: false),
                    label = table.Column<string>(type: "VARCHAR(64)", nullable: false),
                    sort_order = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_equipment_categories", x => x.key);
                });

            // The three types the old CHECK allowed, so every existing equipment row satisfies the new foreign key.
            migrationBuilder.Sql("""
                INSERT INTO equipment_categories (key, label, sort_order) VALUES
                    ('MOBILE_GENERATOR', 'Mobile generator', 0),
                    ('STATIC_GENERATOR', 'Static generator', 1),
                    ('REPLACEMENT_EQUIPMENT', 'Replacement equipment', 2);
                """);

            migrationBuilder.CreateIndex(
                name: "ix_equipment_category",
                table: "equipment",
                column: "category");

            migrationBuilder.AddForeignKey(
                name: "FK_equipment_equipment_categories_category",
                table: "equipment",
                column: "category",
                principalTable: "equipment_categories",
                principalColumn: "key",
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Equipment of an added type cannot satisfy the restored CHECK; Down fails until it is recategorized.
            migrationBuilder.DropForeignKey(
                name: "FK_equipment_equipment_categories_category",
                table: "equipment");

            migrationBuilder.DropTable(
                name: "equipment_categories");

            migrationBuilder.DropIndex(
                name: "ix_equipment_category",
                table: "equipment");

            migrationBuilder.AddCheckConstraint(
                name: "ck_equipment_category",
                table: "equipment",
                sql: "category IN ('MOBILE_GENERATOR', 'STATIC_GENERATOR', 'REPLACEMENT_EQUIPMENT')");
        }
    }
}
