using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using NocIfc.Infrastructure.Persistence.EntityFramework;

namespace NocIfc.Application.Tests;

internal static class TestDatabases
{
    // Creates the schema exactly as Alembic 20261125_0025 left it: the EF baseline migration only.
    // Python-era databases and backups have this shape; later EF migrations must still apply to it.
    public static void CreateBaseline(string path)
    {
        using var context = NocIfcDbContext.Create(path);
        context.GetService<IMigrator>().Migrate(DatabaseMigrator.BaselineMigrationId);
    }
}
