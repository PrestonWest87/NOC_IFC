namespace NocIfc.Application.Abstractions.Settings;

public sealed record SqlServerConnectionInfo(
    string ServerName,
    string IpAddress,
    string InstanceName,
    int? TcpPort,
    string? DatabaseName,
    string Username,
    bool? RequireTls = null);
