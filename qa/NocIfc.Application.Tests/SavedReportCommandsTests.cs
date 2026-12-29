using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Features.Reporting;
using NocIfc.Domain.Reporting;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SavedReportCommandsTests
{
    [Fact]
    public async Task AppliesDefaultsAndRejectsOversizedFields()
    {
        var store = new StubStore();
        var commands = new SavedReportCommands(store);

        await commands.SaveAsync(null, null, null, CancellationToken.None);

        Assert.Equal(("Untitled Report", "Unknown", ""), store.Saved);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            commands.SaveAsync("x", "author", new string('x', 200_001), CancellationToken.None));
    }

    [Fact]
    public async Task StripsEmojiWhenSavingAndWhenReadingOlderReports()
    {
        var store = new StubStore
        {
            Existing =
            [
                new SavedReportEntry(1, "Old 📋 report", "analyst", "Old 🚨 report", DateTime.UtcNow),
            ],
        };
        var commands = new SavedReportCommands(store);

        await commands.SaveAsync("New 📋 report", "analyst", "New 🚨 report", CancellationToken.None);

        Assert.Equal(("New  report", "analyst", "New  report"), store.Saved);
        var displayed = Assert.Single(await commands.GetAllAsync(CancellationToken.None));
        Assert.Equal("Old  report", displayed.Title);
        Assert.Equal("Old  report", displayed.Content);
    }

    private sealed class StubStore : ISavedReportStore
    {
        public (string Title, string Author, string Content)? Saved { get; private set; }
        public IReadOnlyList<SavedReportEntry> Existing { get; init; } = [];
        public Task<IReadOnlyList<SavedReportEntry>> GetAllAsync(CancellationToken cancellationToken) =>
            Task.FromResult(Existing);
        public Task SaveAsync(string title, string author, string content, DateTime createdAtUtc, CancellationToken cancellationToken)
        {
            Saved = (title, author, content);
            return Task.CompletedTask;
        }
        public Task DeleteAsync(int reportId, CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
