using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using NocIfc.Api.Authentication;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Api.Authorization;

// HTTP adapter over EffectiveAccess: the request is allowed when the user holds any listed permission
// ID. IDs are validated against the catalog at startup; denials keep the session (403) and are logged.
public abstract class PermissionFilterAttribute : Attribute, IAuthorizationFilter
{
    private readonly string[] _permissions;
    private readonly string _scope;

    protected PermissionFilterAttribute(string scope, string[] permissions)
    {
        if (permissions.Length == 0)
        {
            throw new ArgumentException("At least one permission is required.", nameof(permissions));
        }
        var unknown = permissions.FirstOrDefault(permission =>
            !PermissionCatalog.ContainsId(permission) || (scope != "any" && scope == "page" != PermissionCatalog.IsPage(permission)));
        if (unknown is not null)
        {
            throw new ArgumentException($"Unknown {scope} permission: {unknown}", nameof(permissions));
        }
        _permissions = permissions;
        if (scope == "any") scope = permissions.All(PermissionCatalog.IsPage) ? "page" : "action";
        _scope = scope == "action" && permissions.All(permission => PermissionCatalog.KindFor(permission) == "tab") ? "tab" : scope;
    }

    public void OnAuthorization(AuthorizationFilterContext context)
    {
        var user = AuthenticatedUserContext.GetUser(context.HttpContext);
        if (user is null)
        {
            context.Result = PermissionResponses.Unauthenticated();
        }
        else if (!user.Access.HasAny(_permissions))
        {
            PermissionResponses.LogDenied(context.HttpContext, user, _permissions, $"{context.HttpContext.Request.Method} {context.HttpContext.Request.Path}");
            context.Result = PermissionResponses.Denied(_permissions, _scope);
        }
    }
}

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true, Inherited = true)]
public sealed class RequirePageAttribute(string permission) : PermissionFilterAttribute("page", [permission]);

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = false, Inherited = true)]
public sealed class RequireAnyPageAttribute(params string[] permissions) : PermissionFilterAttribute("page", permissions);

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true, Inherited = true)]
public sealed class RequireActionAttribute(string permission) : PermissionFilterAttribute("action", [permission]);

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = false, Inherited = true)]
public sealed class RequireAnyActionAttribute(params string[] permissions) : PermissionFilterAttribute("action", permissions);

// Any of the listed IDs, mixing pages, tabs, and actions; for routes shared by a page and an area permission.
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true, Inherited = true)]
public sealed class RequireAnyAttribute(params string[] permissions) : PermissionFilterAttribute("any", permissions);

// User administrators or any area moderator (catalog areas[].admin_permission); the role-assignment command
// narrows which roles and accounts each of them may change.
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = false, Inherited = true)]
public sealed class RequireRoleAssignmentAttribute() : PermissionFilterAttribute("action", [.. PermissionCatalog.RoleAssignmentIds]);

internal static class PermissionResponses
{
    public static ObjectResult Unauthenticated() => new(new
    {
        detail = new { code = "unauthenticated", message = "Not authenticated" },
    })
    {
        StatusCode = StatusCodes.Status401Unauthorized,
    };

    public static ObjectResult Denied(string permission, string scope) => Denied([permission], scope);

    public static ObjectResult Denied(IReadOnlyList<string> permissions, string scope)
    {
        var permission = string.Join(" or ", permissions);
        var label = string.Join(" or ", permissions.Select(PermissionCatalog.LabelFor));
        var message = scope switch
        {
            "page" => $"Missing page permission: {label}",
            "tab" => $"Missing tab permission: {label}",
            _ => $"Missing permission: {label}",
        };
        return new ObjectResult(new
        {
            detail = new
            {
                code = "permission_denied",
                scope,
                permission,
                label,
                message,
            },
        })
        {
            StatusCode = StatusCodes.Status403Forbidden,
        };
    }

    // FR-022: denials go to the application log only, never to the audit table.
    public static void LogDenied(HttpContext context, AuthenticatedUser user, IReadOnlyList<string> permissions, string target) =>
        context.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger("NocIfc.Authorization")
            .LogWarning("Authorization denied: user {UserId} ({Username}) lacks {Permission} for {Target}.",
                user.Id, user.Username, string.Join(" or ", permissions), target);
}
