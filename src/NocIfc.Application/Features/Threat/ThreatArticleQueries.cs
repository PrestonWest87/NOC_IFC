using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed class ThreatArticleQueries(IThreatArticleStore articles)
{
    private static readonly HashSet<string> Categories = new(["live", "pinned", "low", "search", "unscored"], StringComparer.Ordinal);

    public Task<IReadOnlyList<ThreatArticle>> GetPinnedAsync(CancellationToken cancellationToken) =>
        articles.GetPinnedAsync(cancellationToken);

    public Task<IReadOnlyList<ThreatArticle>> GetLiveAsync(int limit, CancellationToken cancellationToken)
    {
        if (limit is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(limit), "limit must be between 1 and 100.");
        }
        return articles.GetLiveAsync(limit, DateTime.UtcNow.AddDays(-1), cancellationToken);
    }

    public Task<ThreatArticlePage> GetPageAsync(
        string category,
        string categoryFilter,
        int page,
        int pageSize,
        string? searchTerm,
        int minimumScore,
        CancellationToken cancellationToken)
    {
        if (!Categories.Contains(category))
        {
            throw new ArgumentException("category must be live, pinned, low, search, or unscored.");
        }
        if (page < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(page), "page must be at least 1.");
        }
        if (pageSize is < 5 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(pageSize), "page_size must be between 5 and 100.");
        }
        if (minimumScore < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(minimumScore), "min_score must be non-negative.");
        }
        return articles.GetPageAsync(
            category, categoryFilter, page, pageSize, searchTerm, minimumScore, cancellationToken);
    }

    public async Task<ThreatArticleDetail?> GetDetailAsync(int articleId, CancellationToken cancellationToken)
    {
        var detail = await articles.GetDetailAsync(articleId, cancellationToken);
        return detail is null ? null : detail with
        {
            Iocs = detail.Iocs.Select(ioc => ioc with { Context = IocContextText.Normalize(ioc.Context) }).ToArray(),
        };
    }

    public Task<IReadOnlyList<ThreatArticle>> GetByIdsAsync(
        IReadOnlyList<int> articleIds,
        CancellationToken cancellationToken)
    {
        if (articleIds.Count > 100 || articleIds.Any(id => id <= 0))
        {
            throw new ArgumentException("article_ids must contain at most 100 positive integers.", nameof(articleIds));
        }
        return articles.GetByIdsAsync(articleIds.Distinct().ToArray(), cancellationToken);
    }

    public Task<bool> SaveAiBlufAsync(int articleId, string bluf, CancellationToken cancellationToken)
    {
        if (articleId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(articleId), "article_id must be positive.");
        }
        if (bluf.Length > 200_000)
        {
            throw new ArgumentException("BLUF content must be 200,000 characters or fewer.", nameof(bluf));
        }
        return articles.SaveAiBlufAsync(articleId, bluf, cancellationToken);
    }

    public Task TogglePinAsync(int articleId, CancellationToken cancellationToken) =>
        articles.TogglePinAsync(articleId, cancellationToken);

    public async Task BoostScoreAsync(int articleId, int amount, CancellationToken cancellationToken)
    {
        if (amount is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(amount), "amount must be between 1 and 100.");
        }
        await articles.BoostScoreAsync(articleId, amount, cancellationToken);
    }
}
