using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Features.Reporting;

public sealed class SavedReportCommands(ISavedReportStore reports)
{
    public async Task<IReadOnlyList<SavedReportEntry>> GetAllAsync(CancellationToken cancellationToken)
    {
        var stored = await reports.GetAllAsync(cancellationToken);
        return stored.Select(report => report with
        {
            Title = ReportTextSanitizer.StripEmojiIfPresent(report.Title),
            Content = ReportTextSanitizer.StripEmojiIfPresent(report.Content),
        }).ToArray();
    }

    public Task SaveAsync(string? title, string? author, string? content, CancellationToken cancellationToken)
    {
        title ??= "Untitled Report";
        author ??= "Unknown";
        title = ReportTextSanitizer.StripEmoji(title);
        content = ReportTextSanitizer.StripEmoji(content);
        if (title.Length > 200 || author.Length > 120 || content.Length > 200_000)
        {
            throw new ArgumentException("Saved report fields exceed their maximum length.");
        }
        return reports.SaveAsync(title, author, content, DateTime.UtcNow, cancellationToken);
    }

    public Task DeleteAsync(int reportId, CancellationToken cancellationToken) =>
        reports.DeleteAsync(reportId, cancellationToken);
}
