using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace NocIfc.Infrastructure.Integrations.Threat;

public sealed class CrimeDataCertificatePolicy(ILogger<CrimeDataCertificatePolicy>? logger = null)
{
    public HttpClientHandler CreateHandler() => new()
    {
        ServerCertificateCustomValidationCallback = Validate,
    };

    public bool ShouldAcceptCertificate(SslPolicyErrors errors) => errors == SslPolicyErrors.None;

    private bool Validate(
        HttpRequestMessage request,
        X509Certificate2? certificate,
        X509Chain? chain,
        SslPolicyErrors errors)
    {
        var reportedErrors = certificate is null
            ? errors | SslPolicyErrors.RemoteCertificateNotAvailable
            : errors;
        if (certificate is not null && ShouldAcceptCertificate(reportedErrors)) return true;

        var host = request.RequestUri?.Host ?? "(unknown)";
        var chainStatuses = chain?.ChainStatus.Select(status => status.Status.ToString()).ToArray() ?? [];
        logger?.LogWarning(
            "External HTTPS certificate rejected. host={Host}; policy_errors={PolicyErrors}; chain_statuses={ChainStatuses}.",
            host, reportedErrors, string.Join(",", chainStatuses));
        return false;
    }
}
