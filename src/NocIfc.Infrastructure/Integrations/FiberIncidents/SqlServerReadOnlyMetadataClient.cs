using System.Data;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Authentication;
using Microsoft.Data.SqlClient;
using NocIfc.Application.Abstractions.Settings;

namespace NocIfc.Infrastructure.Integrations.FiberIncidents;

/// <summary>Provides only SQL Server connection tests and parameterized schema metadata reads.</summary>
public sealed class SqlServerReadOnlyMetadataClient : ISqlServerReadOnlyMetadataClient
{
    public const int MaximumColumns = 500;
    public const string TestConnectionSql = "SELECT 1;";
    public const string DiscoverColumnsSql = """
        SELECT TOP (501)
            COLUMN_NAME,
            DATA_TYPE,
            IS_NULLABLE,
            ORDINAL_POSITION,
            CHARACTER_MAXIMUM_LENGTH,
            NUMERIC_PRECISION,
            NUMERIC_SCALE
        FROM INFORMATION_SCHEMA.COLUMNS
        WHERE TABLE_SCHEMA = @schemaName AND TABLE_NAME = @tableName
        ORDER BY ORDINAL_POSITION;
        """;

    public async Task<SqlServerConnectionTestResult> TestConnectionAsync(
        SqlServerConnectionInfo connection,
        string password,
        CancellationToken cancellationToken)
    {
        try
        {
            await using var sqlConnection = CreateConnection(connection, password);
            await sqlConnection.OpenAsync(cancellationToken);
            await using var command = new SqlCommand(TestConnectionSql, sqlConnection)
            {
                CommandTimeout = 10,
            };
            var value = await command.ExecuteScalarAsync(cancellationToken);
            return new SqlServerConnectionTestResult(
                Convert.ToInt32(value, CultureInfo.InvariantCulture) == 1
                    ? SqlServerMetadataStatus.Available
                    : SqlServerMetadataStatus.Unavailable);
        }
        catch (SqlException exception)
        {
            return new SqlServerConnectionTestResult(MapFailure(exception), exception.Number);
        }
        catch (AuthenticationException)
        {
            return new SqlServerConnectionTestResult(SqlServerMetadataStatus.CertificateValidationFailed);
        }
        catch (SocketException exception)
        {
            return new SqlServerConnectionTestResult(MapSocketFailure(exception.SocketErrorCode));
        }
        catch (TimeoutException)
        {
            return new SqlServerConnectionTestResult(SqlServerMetadataStatus.ConnectionTimedOut);
        }
        catch (ArgumentException)
        {
            return new SqlServerConnectionTestResult(SqlServerMetadataStatus.InvalidConfiguration);
        }
        catch (InvalidOperationException)
        {
            return new SqlServerConnectionTestResult(SqlServerMetadataStatus.InvalidConfiguration);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new SqlServerConnectionTestResult(SqlServerMetadataStatus.Unavailable);
        }
    }

    public async Task<SqlServerColumnDiscoveryResult> DiscoverColumnsAsync(
        SqlServerConnectionInfo connection,
        string password,
        string schemaName,
        string tableName,
        CancellationToken cancellationToken)
    {
        try
        {
            await using var sqlConnection = CreateConnection(connection, password);
            await sqlConnection.OpenAsync(cancellationToken);
            await using var command = new SqlCommand(DiscoverColumnsSql, sqlConnection)
            {
                CommandTimeout = 10,
            };
            command.Parameters.Add("@schemaName", SqlDbType.NVarChar, 128).Value = schemaName;
            command.Parameters.Add("@tableName", SqlDbType.NVarChar, 128).Value = tableName;

            var columns = new List<SqlServerColumnMetadata>();
            await using var reader = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess, cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                if (columns.Count == MaximumColumns)
                {
                    return new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.OverLimit, []);
                }
                columns.Add(new SqlServerColumnMetadata(
                    reader.GetString(0),
                    reader.GetString(1),
                    reader.GetString(2).Equals("YES", StringComparison.OrdinalIgnoreCase),
                    reader.GetInt32(3),
                    NullableInt32(reader, 4),
                    NullableInt32(reader, 5),
                    NullableInt32(reader, 6)));
            }

            return columns.Count == 0
                ? new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.TableNotFoundOrNotVisible, [])
                : new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.Available, columns);
        }
        catch (SqlException exception)
        {
            return new SqlServerColumnDiscoveryResult(MapFailure(exception), [], exception.Number);
        }
        catch (AuthenticationException)
        {
            return new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.CertificateValidationFailed, []);
        }
        catch (SocketException exception)
        {
            return new SqlServerColumnDiscoveryResult(MapSocketFailure(exception.SocketErrorCode), []);
        }
        catch (TimeoutException)
        {
            return new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.ConnectionTimedOut, []);
        }
        catch (ArgumentException)
        {
            return new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.InvalidConfiguration, []);
        }
        catch (InvalidOperationException)
        {
            return new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.InvalidConfiguration, []);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.Unavailable, []);
        }
    }

    public static SqlConnectionStringBuilder CreateConnectionStringBuilder(
        SqlServerConnectionInfo connection,
        string password)
    {
        var address = System.Net.IPAddress.Parse(connection.IpAddress);
        var host = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{address}]"
            : address.ToString();
        var requireTls = connection.RequireTls is not false;
        var dataSource = connection.TcpPort is { } port
            ? $"tcp:{host},{port}"
            : $"tcp:{host}\\{connection.InstanceName}";
        var builder = new SqlConnectionStringBuilder
        {
            DataSource = dataSource,
            UserID = connection.Username,
            Password = password,
            Encrypt = requireTls ? SqlConnectionEncryptOption.Mandatory : SqlConnectionEncryptOption.Optional,
            TrustServerCertificate = !requireTls,
            HostNameInCertificate = connection.ServerName,
            ApplicationIntent = ApplicationIntent.ReadOnly,
            ApplicationName = "NOC-IFC Fiber Read-Only",
            ConnectTimeout = 10,
            ConnectRetryCount = 0,
            PersistSecurityInfo = false,
            Pooling = false,
        };
        if (!string.IsNullOrWhiteSpace(connection.DatabaseName))
        {
            builder.InitialCatalog = connection.DatabaseName;
        }
        return builder;
    }

    private static SqlConnection CreateConnection(SqlServerConnectionInfo connection, string password) =>
        new(CreateConnectionStringBuilder(connection, password).ConnectionString);

    private static int? NullableInt32(SqlDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal)
            ? null
            : Convert.ToInt32(reader.GetValue(ordinal), CultureInfo.InvariantCulture);

    private static SqlServerMetadataStatus MapFailure(SqlException exception)
    {
        if (exception.Number is 18456 or 18452)
        {
            return SqlServerMetadataStatus.AuthenticationFailed;
        }

        if (HasCertificateFailure(exception))
        {
            return SqlServerMetadataStatus.CertificateValidationFailed;
        }

        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is SocketException socketException)
            {
                return MapSocketFailure(socketException.SocketErrorCode);
            }
        }

        return exception.Number switch
        {
            -2 => SqlServerMetadataStatus.ConnectionTimedOut,
            2 or 26 or 40 or 53 or 11001 or 10060 or 10061 => SqlServerMetadataStatus.ServerUnreachable,
            _ => SqlServerMetadataStatus.Unavailable,
        };
    }

    private static SqlServerMetadataStatus MapSocketFailure(SocketError error) =>
        error == SocketError.TimedOut
            ? SqlServerMetadataStatus.ConnectionTimedOut
            : SqlServerMetadataStatus.ServerUnreachable;

    private static bool HasCertificateFailure(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is AuthenticationException)
            {
                return true;
            }

            var message = current.Message;
            if (message.Contains("certificate", StringComparison.OrdinalIgnoreCase)
                && (message.Contains("trust", StringComparison.OrdinalIgnoreCase)
                    || message.Contains("chain", StringComparison.OrdinalIgnoreCase)
                    || message.Contains("validation", StringComparison.OrdinalIgnoreCase)
                    || message.Contains("principal", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }
        return false;
    }
}
