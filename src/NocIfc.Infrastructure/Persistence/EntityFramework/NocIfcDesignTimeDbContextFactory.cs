using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

// Used only by `dotnet ef migrations ...`; the path is never opened when adding migrations.
public sealed class NocIfcDesignTimeDbContextFactory : IDesignTimeDbContextFactory<NocIfcDbContext>
{
    public NocIfcDbContext CreateDbContext(string[] args) =>
        NocIfcDbContext.Create(args.FirstOrDefault() ?? Path.Combine(Path.GetTempPath(), "noc-ifc-design.db"));
}
