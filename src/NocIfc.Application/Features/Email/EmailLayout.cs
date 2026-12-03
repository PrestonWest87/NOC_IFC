using System.Net;

namespace NocIfc.Application.Features.Email;

// The shared branded card used by brief and custom-report emails: a coloured header with the title
// and generation time, the caller's body HTML, and the internal-use footer. Title and subtitle are
// HTML-encoded here; bodyHtml must already be safe HTML.
public static class EmailLayout
{
    public static string Card(string title, string generatedAt, string headerColor, string subtitleColor, string bodyHtml) => $"""
        <div style="margin:0;padding:20px;background:#f3f4f6;">
          <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;max-width:850px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;">
            <div style="background:{headerColor};padding:25px 30px;">
              <h1 style="color:#fff;margin:0 0 5px;font-size:22px;font-weight:600;">{WebUtility.HtmlEncode(title)}</h1>
              <p style="color:{subtitleColor};margin:0;font-size:13px;">Generated: {WebUtility.HtmlEncode(generatedAt)}</p>
            </div>
            <div style="padding:30px;font-size:14px;line-height:1.6;color:#374151;">
              {bodyHtml}
            </div>
            <div style="background:#f9fafb;padding:14px 30px;text-align:center;border-top:1px solid #e5e7eb;">
              <p style="margin:0;font-size:11px;color:#9ca3af;">NOC Intelligence Fusion Center &middot; Internal Use Only</p>
            </div>
          </div>
        </div>
        """;
}
