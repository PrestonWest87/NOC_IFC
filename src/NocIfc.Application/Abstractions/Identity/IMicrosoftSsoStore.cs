using NocIfc.Domain.Identity;

namespace NocIfc.Application.Abstractions.Identity;

public interface IMicrosoftSsoStore
{
    /// <summary>Persists a short-lived sign-in flow and reports whether the identity needs an explicit local link.</summary>
    Task<bool> CreateFlowAsync(
        string codeHash,
        string browserBindingHash,
        string tenantId,
        string objectId,
        DateTime createdAt,
        DateTime expiresAt,
        CancellationToken cancellationToken);

    /// <summary>Consumes a linked identity flow and creates a database-backed session atomically.</summary>
    Task<int?> RedeemForSessionAsync(
        string codeHash,
        string browserBindingHash,
        string sessionTokenHash,
        DateTime now,
        CancellationToken cancellationToken);

    /// <summary>Verifies the current local credential, links the identity, consumes the flow, and creates a session atomically.</summary>
    Task<int?> LinkAndCreateSessionAsync(
        string codeHash,
        string browserBindingHash,
        LoginCredential credential,
        string sessionTokenHash,
        DateTime now,
        int maximumAttempts,
        CancellationToken cancellationToken);

    /// <summary>Counts a failed local-password confirmation against a still-valid linking flow.</summary>
    Task RecordFailedLinkAttemptAsync(
        string codeHash,
        string browserBindingHash,
        DateTime now,
        int maximumAttempts,
        CancellationToken cancellationToken);
}
