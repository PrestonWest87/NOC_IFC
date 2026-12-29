using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Abstractions.Reporting;

/// <summary>A sent or scheduled Fiber Maintenance Notification that may describe an Intrusive MOP; <paramref name="Fields"/> are its composer values by key.</summary>
public sealed record MopSuggestionSource(
    int EmailId, string Status, string Subject, IReadOnlyDictionary<string, string> Fields, DateTime? SentUtc, DateTime? ScheduledUtc);

/// <summary>Stores the Intrusive MOPs entered on the Infrastructure tab.</summary>
public interface IIntrusiveMopStore
{
    /// <summary>
    /// Saves <paramref name="mop"/> (its Id is ignored) and returns it with the new Id. Throws <see cref="InvalidOperationException"/>
    /// when a MOP was already added from the same source email.
    /// </summary>
    Task<IntrusiveMop> AddAsync(IntrusiveMop mop, CancellationToken cancellationToken);

    /// <summary>False when no MOP has <paramref name="id"/>.</summary>
    Task<bool> DeleteAsync(int id, CancellationToken cancellationToken);

    /// <summary>MOPs dated on or after <paramref name="fromDate"/> (every MOP when null), newest date first, at most <paramref name="limit"/>.</summary>
    Task<IReadOnlyList<IntrusiveMop>> ListAsync(DateOnly? fromDate, int limit, CancellationToken cancellationToken);

    /// <summary>
    /// Fiber Maintenance Notifications sent, sending, or scheduled, created since <paramref name="sinceUtc"/>, that no MOP was
    /// added from: one per company fan-out group (its first message), never BCC copies, newest first.
    /// </summary>
    Task<IReadOnlyList<MopSuggestionSource>> GetFiberMaintenanceSourcesAsync(DateTime sinceUtc, int limit, CancellationToken cancellationToken);
}
