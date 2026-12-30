using System.Text.RegularExpressions;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed class ThreatArticleQueries(IThreatArticleStore articles)
{
    private static readonly HashSet<string> Categories = new(["live", "pinned", "low", "search", "unscored"], StringComparer.Ordinal);
    private static readonly Regex SearchRegex = new("\"([^\"\\r\\n]+)\"|([^,;\\s]+)", RegexOptions.Compiled | RegexOptions.CultureInvariant);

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

    public Task<ThreatArticleDetail?> GetDetailAsync(int articleId, CancellationToken cancellationToken) =>
        articles.GetDetailAsync(articleId, cancellationToken);

    public async Task<IReadOnlyList<ThreatArticle>> SearchArticlesAsync(
        string target,
        int daysBack,
        CancellationToken cancellationToken)
    {
        if (daysBack is < 1 or > 30)
        {
            throw new ArgumentOutOfRangeException(nameof(daysBack), "days_back must be between 1 and 30.");
        }
        var terms = ParseSearchTerms(target);
        if (terms.Count == 0)
        {
            return [];
        }
        return await articles.SearchArticlesAsync(
            DateTime.UtcNow.AddDays(-daysBack), terms, 30, cancellationToken);
    }

    public static IReadOnlyList<string> ParseSearchTerms(string? target)
    {
        var value = (target ?? "").Trim();
        if (value.Length == 0)
        {
            return [];
        }
        if (value.Length > 500)
        {
            throw new ArgumentException("Search input must be 500 characters or fewer.");
        }
        if (value.Count(character => character == '"') % 2 != 0)
        {
            throw new ArgumentException("Search phrases must use balanced quotation marks.");
        }
        var terms = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in SearchRegex.Matches(value))
        {
            var term = (match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value).Trim();
            if (term.Length > 0 && seen.Add(term))
            {
                terms.Add(term);
                if (terms.Count == 50)
                {
                    break;
                }
            }
        }
        return terms;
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
