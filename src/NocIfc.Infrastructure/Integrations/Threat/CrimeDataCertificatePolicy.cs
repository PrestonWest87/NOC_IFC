using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NocIfc.Infrastructure.Integrations.Threat;

public sealed class CrimeDataCertificatePolicy
{
    private const string CadHost = "web.littlerock.state.ar.us";
    // shortcut: accept only this pinned expired CAD leaf certificate; remove the exception when the provider renews it.
    private const string ExpiredCadCertificateSha256 = "028BB20082A15E639730E079C7B5F2CF864725E330533FB4B327AF08A9E10BCA";
    private int _expiredCadPinActive = 1;

    public HttpClientHandler CreateHandler() => new()
    {
        ServerCertificateCustomValidationCallback = Validate,
    };

    public bool ShouldAcceptCertificate(
        string? host,
        string? sha256Fingerprint,
        SslPolicyErrors errors,
        IReadOnlyCollection<X509ChainStatusFlags> chainStatuses)
    {
        if (errors == SslPolicyErrors.None)
        {
            if (string.Equals(host, CadHost, StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Exchange(ref _expiredCadPinActive, 0);
            }
            return true;
        }
        return Volatile.Read(ref _expiredCadPinActive) != 0
            && ShouldAcceptExpiredCadCertificate(host, sha256Fingerprint, errors, chainStatuses);
    }

    private static bool ShouldAcceptExpiredCadCertificate(
        string? host,
        string? sha256Fingerprint,
        SslPolicyErrors errors,
        IReadOnlyCollection<X509ChainStatusFlags> chainStatuses) =>
        string.Equals(host, CadHost, StringComparison.OrdinalIgnoreCase)
        && string.Equals(sha256Fingerprint, ExpiredCadCertificateSha256, StringComparison.OrdinalIgnoreCase)
        && errors == SslPolicyErrors.RemoteCertificateChainErrors
        && chainStatuses.Count > 0
        && chainStatuses.All(status => status == X509ChainStatusFlags.NotTimeValid);

    private bool Validate(
        HttpRequestMessage request,
        X509Certificate2? certificate,
        X509Chain? chain,
        SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None) return true;
        if (certificate is null || chain is null) return false;
        return ShouldAcceptCertificate(
            request.RequestUri?.Host,
            certificate.GetCertHashString(HashAlgorithmName.SHA256),
            errors,
            chain.ChainStatus.Select(status => status.Status).ToArray());
    }
}
