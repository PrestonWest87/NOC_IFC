using NocIfc.Domain.Identity;

namespace NocIfc.Application.Abstractions.Identity;

public enum RoleDeleteStatus
{
    Deleted,
    NotFound,
    InUse,
}

public sealed record RoleDeleteResult(RoleDeleteStatus Status, int AssignedUsers = 0, int PendingInvitations = 0);

public interface IRoleWriter
{
    Task<bool> CreateAsync(RoleDefinition role, int actorUserId, CancellationToken cancellationToken);
    Task<bool> UpdateAsync(RoleDefinition role, int actorUserId, CancellationToken cancellationToken);
    Task<RoleDeleteResult> DeleteAsync(string name, int actorUserId, CancellationToken cancellationToken);
}
