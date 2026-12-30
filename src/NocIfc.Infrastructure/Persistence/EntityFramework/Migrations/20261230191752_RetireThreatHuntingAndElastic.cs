using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    /// <inheritdoc />
    public partial class RetireThreatHuntingAndElastic : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                DELETE FROM role_permissions
                WHERE permission_id IN (
                    'page.threat-hunting',
                    'tab.threat-hunting.ioc',
                    'tab.threat-hunting.hunt',
                    'tab.threat-hunting.siem'
                );
                """);

            migrationBuilder.Sql("DELETE FROM scheduler_job_config WHERE job_key = 'elastic_sync';");

            migrationBuilder.DropTable(
                name: "elastic_events");

            migrationBuilder.DropTable(
                name: "extracted_iocs");

            migrationBuilder.DropColumn(
                name: "elastic_api_key",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "elastic_ca_certs",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "elastic_max_results",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "elastic_request_timeout",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "elastic_url",
                table: "system_config");

            migrationBuilder.DropColumn(
                name: "elastic_verify_certs",
                table: "system_config");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder) =>
            throw new NotSupportedException(
                "RetireThreatHuntingAndElastic is forward-only. Restore a verified pre-migration backup to roll back.");
    }
}
