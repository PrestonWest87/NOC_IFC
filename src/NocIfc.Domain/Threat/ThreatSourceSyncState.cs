namespace NocIfc.Domain.Threat;

public static class ThreatSourceKinds
{
    public const string RssFeed = "rss_feed";
    public const string CisaKev = "cisa_kev";
    public const string Crime = "crime";
}

public static class ThreatSourceKeys
{
    public const string CisaKev = "cisa_kev";
    public const string Crime = "crime";

    public static string RssFeed(int feedId) => feedId > 0
        ? $"rss:{feedId}"
        : throw new ArgumentOutOfRangeException(nameof(feedId));
}

public static class ThreatSourceFailureKinds
{
    public const string Timeout = "timeout";
    public const string Transport = "transport";
    public const string Http = "http";
    public const string Parse = "parse";
    public const string Provider = "provider";
}

public static class ThreatSourceFreshnessStatuses
{
    public const string Current = "current";
    public const string Empty = "empty";
    public const string Degraded = "degraded";
    public const string Stale = "stale";
    public const string Error = "error";
    public const string Disabled = "disabled";
    public const string Unknown = "unknown";
}

public sealed record ThreatSourceSyncState(
    string SourceKey,
    string SourceKind,
    DateTime LastAttemptAt,
    DateTime? LastSuccessAt,
    string? LastFailureKind,
    int? LastHttpStatus,
    int? LastDurationMs,
    int? ItemsSeen,
    int? ItemsAdded);
