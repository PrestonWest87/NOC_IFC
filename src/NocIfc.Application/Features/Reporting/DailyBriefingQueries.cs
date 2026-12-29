using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Features.Reporting;

public sealed class DailyBriefingQueries(IDailyBriefingStore briefings)
{
    public async Task<IReadOnlyList<DailyBriefingEntry>> GetAllAsync(CancellationToken cancellationToken)
    {
        var stored = await briefings.GetAllAsync(cancellationToken);
        return stored.Select(report => report with { Content = ReportTextSanitizer.StripEmojiIfPresent(report.Content) }).ToArray();
    }
}
