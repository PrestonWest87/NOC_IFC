namespace NocIfc.Application.Abstractions.Threat;

public sealed record ArticleRescoreCandidate(
    int Id,
    string? Title,
    string? Summary,
    string? Link,
    DateTime? PublishedDate,
    string? Source,
    string? Category,
    string? KeywordsFoundJson,
    bool? IsPinned,
    string? StoryGroup,
    double? Score,
    double? ScoreBase,
    int ManualScoreBoost,
    double? LegacyScore,
    string ScoreStatus,
    int? ScoreMethodVersion,
    DateTime? ScoreAssessedAt,
    string? ScoreDetailsJson);

public sealed record ArticleRescoreUpdate(
    int Id,
    double? ScoreBase,
    double? Score,
    double? LegacyScore,
    string ScoreStatus,
    int? ScoreMethodVersion,
    DateTime? ScoreAssessedAt,
    string? ScoreDetailsJson,
    bool IsBubbled);

public sealed record ArticleRescoreCounts(
    int CandidateCount,
    int LegacyScoreCount,
    int LegacyStatusCount,
    int UnscoredCount);

public interface IArticleRescoreStore
{
    Task<ArticleRescoreCounts> GetRescoreCountsAsync(int methodVersion, CancellationToken cancellationToken);
    Task<IReadOnlyList<ArticleRescoreCandidate>> GetRescoreBatchAsync(
        int afterId,
        int methodVersion,
        int limit,
        CancellationToken cancellationToken);
    Task ApplyRescoreBatchAsync(IReadOnlyList<ArticleRescoreUpdate> updates, CancellationToken cancellationToken);
}
