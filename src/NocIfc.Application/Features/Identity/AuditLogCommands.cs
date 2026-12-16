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
        // Audit records keep the page's display label; authorization uses its permission ID.
        var pageId = page == AccountSettingsPage ? null : PermissionCatalog.PageIdForLabel(page);
        var expectedRoute = page == AccountSettingsPage ? "/account" : pageId is null ? null : PermissionCatalog.RouteForPage(pageId);
        if (expectedRoute is null || !string.Equals(expectedRoute, route, StringComparison.Ordinal))
        {
            throw new ArgumentException("page and route must identify a known workspace page.");
        }

        if (pageId is not null && !actor.Access.Has(pageId))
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

        var restrictedTabPermission = tabId is null || pageId is null ? null : PermissionCatalog.RestrictedTabPermission(pageId, tabId);
        if (restrictedTabPermission is not null && !actor.Access.Has(restrictedTabPermission))
        {
            throw new AuditPermissionDeniedException(restrictedTabPermission, "action");
        }
        if (page == AccountSettingsPage && tabId == "recovery" && actor.AccountType == "display")
        {
            throw new AuditPermissionDeniedException("Recovery email for individual accounts", "tab");
        }

        if (tabPermission is not null)
        {
            if (pageId is null || !PermissionCatalog.ContainsTabForPage(pageId, tabPermission))
            {
                throw new ArgumentException("tab_permission is not a tab of the requested page.");
            }
            if (!actor.Access.Has(tabPermission))
            {
                throw new AuditPermissionDeniedException(tabPermission, "tab");
            }
        }
        else if (tabId is not null && pageId is not null && !actor.IsAdministrator && PermissionCatalog.HasTabGrants(pageId))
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
