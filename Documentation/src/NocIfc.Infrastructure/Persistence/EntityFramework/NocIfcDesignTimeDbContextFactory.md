# `NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDesignTimeDbContextFactory.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDesignTimeDbContextFactory.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDesignTimeDbContextFactory.cs)

Lets `dotnet ef` construct [`NocIfcDbContext`](NocIfcDbContext.md) when adding migrations or checking `dotnet ef migrations has-pending-model-changes`. The temporary path it supplies is not opened by those commands. Runtime code uses `NocIfcDbContext.Create`.
