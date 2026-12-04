using System.Net;
using System.Text.RegularExpressions;

namespace NocIfc.Application.Features.Threat;

/// <summary>
/// Plain-text form of an IOC context snippet. Indicators are extracted from raw article HTML (so URLs inside
/// <c>href</c> attributes are found), which leaves tags, tags cut off by the context window, and entities in the
/// snippet. Applied when contexts are stored and again when they are read, for rows stored before this existed.
/// </summary>
public static class IocContextText
{
    private const string Ellipsis = "...";
    private static readonly Regex ScriptOrStyle = new(@"<(script|style)\b[^>]*>.*?(</\1\s*>|$)", RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex Tag = new(@"</?[A-Za-z!][^<>]*>", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    // A tag cut off by the window: an attribute tail at the start, or an unclosed tag opening at the end.
    private static readonly Regex LeadingFragment = new(@"^[^<>]*=\s*[""'][^<>]*>", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex TrailingFragment = new(@"</?[A-Za-z!][^<>]*$", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex Whitespace = new(@"\s+", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static string? Normalize(string? context)
    {
        if (string.IsNullOrEmpty(context)) return context;
        var leading = context.StartsWith(Ellipsis, StringComparison.Ordinal);
        var trailing = context.Length > Ellipsis.Length && context.EndsWith(Ellipsis, StringComparison.Ordinal);
        var core = context[(leading ? Ellipsis.Length : 0)..(context.Length - (trailing ? Ellipsis.Length : 0))];

        core = ScriptOrStyle.Replace(core, " ");
        core = LeadingFragment.Replace(core, " ");
        core = TrailingFragment.Replace(core, " ");
        core = Tag.Replace(core, " ");
        // Decode after stripping so encoded text such as "&lt;b&gt;" stays literal rather than becoming a tag.
        core = Whitespace.Replace(WebUtility.HtmlDecode(core), " ").Trim();
        if (core.Length == 0) return "Context unavailable.";
        return $"{(leading ? Ellipsis : "")}{core}{(trailing ? Ellipsis : "")}";
    }
}
