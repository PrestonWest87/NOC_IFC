using Microsoft.Data.SqlClient;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Infrastructure.Integrations.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqlServerReadOnlyMetadataClientTests
{
    [Fact]
    public void NamedInstanceConnectionUsesTheConfiguredIpAndValidatesTheServerCertificate()
    {
        var connection = new SqlServerConnectionInfo(
            "sql01.example.internal", "10.20.30.40", "FIBER", null, "FiberOps", "ifc_reader");

        var builder = SqlServerReadOnlyMetadataClient.CreateConnectionStringBuilder(connection, "not-a-real-password");

        Assert.Equal("tcp:10.20.30.40\\FIBER", builder.DataSource);
        Assert.Equal("sql01.example.internal", builder.HostNameInCertificate);
        Assert.Equal("FiberOps", builder.InitialCatalog);
        Assert.Equal("ifc_reader", builder.UserID);
        Assert.Equal(ApplicationIntent.ReadOnly, builder.ApplicationIntent);
        Assert.Equal(SqlConnectionEncryptOption.Mandatory, builder.Encrypt);
        Assert.False(builder.TrustServerCertificate);
        Assert.False(builder.Pooling);
    }

    [Fact]
    public void ExplicitTcpPortUsesARestrictedTcpTarget()
    {
        var connection = new SqlServerConnectionInfo(
            "sql01.example.internal", "10.20.30.40", "FIBER", 1544, null, "ifc_reader");

        var builder = SqlServerReadOnlyMetadataClient.CreateConnectionStringBuilder(connection, "not-a-real-password");

        Assert.Equal("tcp:10.20.30.40,1544", builder.DataSource);
        Assert.True(string.IsNullOrEmpty(builder.InitialCatalog));
        Assert.Equal(ApplicationIntent.ReadOnly, builder.ApplicationIntent);
    }

    [Fact]
    public void DevOptionalTlsModeDoesNotRequireEncryptionAndAcceptsAForcedServerCertificate()
    {
        var connection = new SqlServerConnectionInfo(
            "sql01.example.internal", "10.20.30.40", "FIBER", null, "FiberOps", "ifc_reader", RequireTls: false);

        var builder = SqlServerReadOnlyMetadataClient.CreateConnectionStringBuilder(connection, "not-a-real-password");

        Assert.Equal(SqlConnectionEncryptOption.Optional, builder.Encrypt);
        Assert.True(builder.TrustServerCertificate);
    }

    [Fact]
    public void BracketsIpv6AddressWhenBuildingTcpTarget()
    {
        var connection = new SqlServerConnectionInfo(
            "sql01.example.internal", "fd00::15", "", 1544, null, "ifc_reader");

        var builder = SqlServerReadOnlyMetadataClient.CreateConnectionStringBuilder(connection, "not-a-real-password");

        Assert.Equal("tcp:[fd00::15],1544", builder.DataSource);
    }

    [Fact]
    public void OnlySelectAndSqlServerMetadataQueriesAreAvailableToTheConnector()
    {
        Assert.Equal("SELECT 1;", SqlServerReadOnlyMetadataClient.TestConnectionSql);
        Assert.StartsWith("SELECT TOP (501)", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.Ordinal);
        Assert.Contains("INFORMATION_SCHEMA.COLUMNS", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.Ordinal);
        Assert.Contains("TABLE_SCHEMA = @schemaName", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.Ordinal);
        Assert.Contains("TABLE_NAME = @tableName", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.Ordinal);
        Assert.DoesNotContain("INSERT", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("UPDATE", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DELETE", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CREATE", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DROP", SqlServerReadOnlyMetadataClient.DiscoverColumnsSql, StringComparison.OrdinalIgnoreCase);
    }
}
