namespace NocIfc.Infrastructure.Persistence.Sqlite;

internal static class SqliteArticleScoreSql
{
    public const string Scored = "score_status = 'scored'";
    public const string ScoredWatchOrHigher = "score_status = 'scored' AND score >= 40.0";
    public const string RiskEvidenceWatchOrHigher = "score_status IN ('scored', 'uncertain') AND score >= 40.0";
    public const string ScoredHighOrCritical = "score_status = 'scored' AND score >= 50.0";
    public const string PrioritizedHighOrCritical = "score_status IN ('scored', 'uncertain') AND score >= 50.0";
    public const string ScoredCritical = "score_status = 'scored' AND score >= 80.0";
    public const string ScoredLow = "score_status = 'scored' AND score < 50.0";
    public const string Unscored = "score_status IN ('legacy', 'unscored') OR score IS NULL";
}
