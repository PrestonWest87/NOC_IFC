using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class RemoveGmailSender : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Plain DROP COLUMN (SQLite 3.35+) leaves the rest of system_config untouched. EF's
            // DropColumn rebuilds the table, which would add AUTOINCREMENT the baseline never had.
            // Dropping the columns also removes the stored Gmail OAuth client secret and refresh token.
            migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN active_smtp_provider;");
            migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN gmail_smtp_client_id;");
            migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN gmail_smtp_client_secret;");
            migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN gmail_smtp_enabled;");
            migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN gmail_smtp_password;");
            migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN gmail_smtp_refresh_token;");
            migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN gmail_smtp_sender;");
            migrationBuilder.Sql("ALTER TABLE system_config DROP COLUMN gmail_smtp_username;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "active_smtp_provider",
                table: "system_config",
                type: "VARCHAR(16)",
                nullable: false,
                defaultValue: "smtp");

            migrationBuilder.AddColumn<string>(
                name: "gmail_smtp_client_id",
                table: "system_config",
                type: "VARCHAR(255)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "gmail_smtp_client_secret",
                table: "system_config",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "gmail_smtp_enabled",
                table: "system_config",
                type: "BOOLEAN",
                nullable: false,
                defaultValueSql: "0");

            migrationBuilder.AddColumn<string>(
                name: "gmail_smtp_password",
                table: "system_config",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "gmail_smtp_refresh_token",
                table: "system_config",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "gmail_smtp_sender",
                table: "system_config",
                type: "VARCHAR(254)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "gmail_smtp_username",
                table: "system_config",
                type: "VARCHAR(254)",
                nullable: true);
        }
    }
}
