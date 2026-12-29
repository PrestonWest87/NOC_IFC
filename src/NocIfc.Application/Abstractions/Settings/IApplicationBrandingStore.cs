using NocIfc.Application.Features.Settings;

namespace NocIfc.Application.Abstractions.Settings;

public interface IApplicationBrandingStore
{
    Task<BrandingSettings?> GetAsync(CancellationToken cancellationToken);
    Task SaveAsync(BrandingSettings settings, string updatedBy, CancellationToken cancellationToken);
}
