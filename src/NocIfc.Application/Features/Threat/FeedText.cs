using System.Net;
using System.Text.RegularExpressions;

namespace NocIfc.Application.Features.Threat;

/// <summary>
/// Plain text from feed HTML: removes script/style blocks, tags, and tags cut off at either end, then decodes
/// entities and collapses whitespace. Shared by IOC contexts and cloud provider incidents.
/// </summary>
public static class FeedText
{
    private static readonly Regex ScriptOrStyle = new(@"<(script|style)\b[^>]*>.*?(</\1\s*>|$)", RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex Tag = new(@"</?[A-Za-z!][^<>]*>", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    // A tag cut off by a window: an attribute tail at the start, or an unclosed tag opening at the end.
    private static readonly Regex LeadingFragment = new(@"^[^<>]*=\s*[""'][^<>]*>", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex TrailingFragment = new(@"</?[A-Za-z!][^<>]*$", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex Whitespace = new(@"\s+", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static string? ToPlainText(string? html)
    {
        if (string.IsNullOrEmpty(html)) return html;
        var text = ScriptOrStyle.Replace(html, " ");
        text = LeadingFragment.Replace(text, " ");
        text = TrailingFragment.Replace(text, " ");
        text = Tag.Replace(text, " ");
        // Decode after stripping so encoded text such as "&lt;b&gt;" stays literal rather than becoming a tag.
        return Whitespace.Replace(WebUtility.HtmlDecode(text), " ").Trim();
    }
}
