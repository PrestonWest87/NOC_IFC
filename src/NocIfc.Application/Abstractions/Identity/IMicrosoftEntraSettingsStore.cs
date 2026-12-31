using NocIfc.Application.Features.Identity;

namespace NocIfc.Application.Abstractions.Identity;

public interface IMicrosoftEntraSettingsStore
{
    /// <summary>Returns the administrator-managed configuration, or null when environment settings are active.</summary>
    Task<MicrosoftEntraConfiguration?> GetAsync(CancellationToken cancellationToken);

    Task SaveAsync(MicrosoftEntraConfiguration settings, CancellationToken cancellationToken);

    /// <summary>Removes the administrator override and returns configuration control to the environment.</summary>
    Task ResetAsync(CancellationToken cancellationToken);
}
