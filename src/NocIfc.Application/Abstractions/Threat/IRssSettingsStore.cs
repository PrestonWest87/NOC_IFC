using NocIfc.Domain.Threat;

namespace NocIfc.Application.Abstractions.Threat;

public interface IRssSettingsStore
{
    Task<RssSettingsCatalog> GetCatalogAsync(CancellationToken cancellationToken);
    Task AddKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken);
    Task AddFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken);
    /// <summary>Adds keywords and updates the weight of existing ones (matched by word); returns how many were added.</summary>
    Task<int> UpsertKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken);
    /// <summary>Adds feeds and renames existing ones (matched by URL); returns how many were added.</summary>
    Task<int> UpsertFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken);
    Task<KeywordDirectoryEntry?> UpdateKeywordWeightAsync(int keywordId, int weight, CancellationToken cancellationToken);
    Task<FeedSourceEntry?> UpdateFeedReliabilityTierAsync(int feedId, string reliabilityTier, CancellationToken cancellationToken);
    Task DeleteKeywordAsync(int keywordId, CancellationToken cancellationToken);
    Task DeleteFeedAsync(int feedId, CancellationToken cancellationToken);
}
