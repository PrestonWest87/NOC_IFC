using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class SplitPersonnelContact : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Plain ADD/DROP COLUMN (SQLite 3.35+) keeps the table, its CHECKs, and the equipment.tech_id foreign key;
            // EF's DropColumn would rebuild it. A contact containing "@" becomes the email; anything else becomes the phone.
            migrationBuilder.Sql("ALTER TABLE personnel ADD COLUMN email VARCHAR(254) NULL;");
            migrationBuilder.Sql("ALTER TABLE personnel ADD COLUMN phone VARCHAR(64) NULL;");
            migrationBuilder.Sql("""
                UPDATE personnel SET
                    email = CASE WHEN instr(contact, '@') > 0 THEN NULLIF(trim(contact), '') END,
                    phone = CASE WHEN instr(contact, '@') = 0 THEN NULLIF(trim(contact), '') END;
                """);
            migrationBuilder.Sql("ALTER TABLE personnel DROP COLUMN contact;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("ALTER TABLE personnel ADD COLUMN contact VARCHAR(255) NOT NULL DEFAULT '';");
            migrationBuilder.Sql("UPDATE personnel SET contact = COALESCE(email, phone, '');");
            migrationBuilder.Sql("ALTER TABLE personnel DROP COLUMN email;");
            migrationBuilder.Sql("ALTER TABLE personnel DROP COLUMN phone;");
        }
    }
}
