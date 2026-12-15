using NocIfc.Application.Features.Settings;

namespace NocIfc.Application.Abstractions.Settings;

public interface IAssetInventoryStore
{
    Task ReplaceSoftwareAssetsAsync(IReadOnlyList<string> names, CancellationToken cancellationToken);
    Task ReplaceHardwareAssetsAsync(IReadOnlyList<HardwareAssetImportRow> assets, CancellationToken cancellationToken);
    Task<IReadOnlyList<string>> GetSoftwareNamesAsync(CancellationToken cancellationToken);
    /// <summary>Every hardware asset as column name to value, using the importable columns.</summary>
    Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> GetHardwareAssetsAsync(CancellationToken cancellationToken);
}
