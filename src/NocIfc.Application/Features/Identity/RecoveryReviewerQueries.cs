using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Identity;

public sealed class RecoveryReviewerQueries(IUserDirectory users, IRoleDirectory roles)
{
    public async Task<IReadOnlyList<string>> GetEmailAddressesAsync(
        string requiredAction,
        int? excludeUserId,
        CancellationToken cancellationToken)
    {
        var roleDefinitions = await roles.GetAllAsync(cancellationToken);
        var userRows = await users.GetAllAsync(cancellationToken);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var reviewers = new List<string>();
        foreach (var reviewer in userRows)
        {
            if (reviewer.Id == excludeUserId
                || !reviewer.IsActive
                || !reviewer.EmailVerified
                || string.IsNullOrEmpty(reviewer.Email))
            {
                continue;
            }

            var granted = roleDefinitions
                .Where(item => reviewer.Roles.Contains(item.Name, StringComparer.Ordinal))
                .SelectMany(item => item.Permissions)
                .ToHashSet(StringComparer.Ordinal);
            var authorized = granted.Contains(EffectiveAccess.SystemAdmin)
                || granted.Contains(requiredAction)
                && granted.Contains("tab.admin.users")
                && granted.Contains("page.admin");
            if (authorized && seen.Add(reviewer.Email))
            {
                reviewers.Add(reviewer.Email);
            }
        }

        return reviewers;
    }
}
