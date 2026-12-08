using NocIfc.Application.Abstractions.Identity;

namespace NocIfc.Application.Features.Identity;

public sealed class AuditLogQueries(IAuditLogStore store)
{
    public const int DefaultPageSize = 100;
    public const int MaxPageSize = 200;

    public Task<AuditLogPage> GetPageAsync(int? beforeId, int pageSize, CancellationToken cancellationToken)
    {
        if (beforeId is <= 0)
        {
            throw new ArgumentException("before_id must be a positive event ID.");
        }
        if (pageSize is < 1 or > MaxPageSize)
        {
            throw new ArgumentException($"limit must be between 1 and {MaxPageSize}.");
        }
        return store.GetPageAsync(beforeId, pageSize, cancellationToken);
    }
}
