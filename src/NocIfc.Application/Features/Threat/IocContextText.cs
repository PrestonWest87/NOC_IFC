namespace NocIfc.Application.Features.Threat;

/// <summary>
/// Plain-text form of an IOC context snippet. Indicators are extracted from raw article HTML (so URLs inside
/// <c>href</c> attributes are found), which leaves tags, tags cut off by the context window, and entities in the
/// snippet. Applied when contexts are stored and again when they are read, for rows stored before this existed.
/// </summary>
public static class IocContextText
{
    private const string Ellipsis = "...";

    public static string? Normalize(string? context)
    {
        if (string.IsNullOrEmpty(context)) return context;
        var leading = context.StartsWith(Ellipsis, StringComparison.Ordinal);
        var trailing = context.Length > Ellipsis.Length && context.EndsWith(Ellipsis, StringComparison.Ordinal);
        var core = context[(leading ? Ellipsis.Length : 0)..(context.Length - (trailing ? Ellipsis.Length : 0))];

        core = FeedText.ToPlainText(core)!;
        if (core.Length == 0) return "Context unavailable.";
        return $"{(leading ? Ellipsis : "")}{core}{(trailing ? Ellipsis : "")}";
    }
}
