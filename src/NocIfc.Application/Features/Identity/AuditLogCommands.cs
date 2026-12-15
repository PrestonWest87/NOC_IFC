using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Identity;

public sealed class AuditLogCommands(IAuditLogStore store)
{
    public const string AccountSettingsPage = "Account settings";

    public async Task RecordPageViewAsync(AuthenticatedUser actor, AuditPageView view, CancellationToken cancellationToken)
    {
        var page = Required("page", view.Page, 80);
        var route = Required("route", view.Route, 128);
        var expectedRoute = page == AccountSettingsPage ? "/account" : PermissionCatalog.RouteForPage(page);
        if (expectedRoute is null || !string.Equals(expectedRoute, route, StringComparison.Ordinal))
        {
            throw new ArgumentException("page and route must identify a known workspace page.");
        }

        if (page != AccountSettingsPage && !actor.IsAdministrator && !actor.AllowedPages.Contains(page, StringComparer.Ordinal))
        {
            throw new AuditPermissionDeniedException(page, "page");
        }

        var tabId = Optional("tab_id", view.TabId, 64);
        var tabLabel = Optional("tab_label", view.TabLabel, 80);
        var tabPermission = Optional("tab_permission", view.TabPermission, 128);
        if ((tabId is null) != (tabLabel is null))
        {
            throw new ArgumentException("tab_id and tab_label must either both be supplied or both be empty.");
        }

        if (tabId is not null && PermissionCatalog.IsAdministratorOnlyTab(page, tabId) && !actor.IsAdministrator)
        {
            throw new AuditPermissionDeniedException("Administrator", "role");
        }
        if (page == AccountSettingsPage && tabId == "recovery" && actor.AccountType == "display")
        {
            throw new AuditPermissionDeniedException("Recovery email for individual accounts", "tab");
        }

        if (tabPermission is not null)
        {
            if (!PermissionCatalog.ContainsTabForPage(page, tabPermission))
            {
                throw new ArgumentException("tab_permission is not a tab of the requested page.");
            }
            if (!actor.IsAdministrator && !actor.AllowedActions.Contains(tabPermission, StringComparer.Ordinal))
            {
                throw new AuditPermissionDeniedException(tabPermission, "tab");
            }
        }
        else if (tabId is not null && !actor.IsAdministrator && PermissionCatalog.HasTabGrants(page))
        {
            throw new ArgumentException("tab_permission is required for this page's restricted tabs.");
        }

        await store.RecordPageViewAsync(actor.Id, new AuditPageView(page, route, tabId, tabLabel, tabPermission), cancellationToken);
    }

    private static string Required(string field, string? value, int maxLength)
    {
        var trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > maxLength)
        {
            throw new ArgumentException($"{field} is required and must be at most {maxLength} characters.");
        }
        return trimmed;
    }

    private static string? Optional(string field, string? value, int maxLength)
    {
        var trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }
        return trimmed.Length <= maxLength
            ? trimmed
            : throw new ArgumentException($"{field} must be at most {maxLength} characters.");
    }
}

public sealed class AuditPermissionDeniedException(string permission, string scope)
    : Exception($"Missing {scope} permission: {permission}")
{
    public string Permission { get; } = permission;
    public string Scope { get; } = scope;
}
