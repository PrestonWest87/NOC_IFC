using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Api.Authorization;
using NocIfc.Api.Controllers;
using NocIfc.Api.Middleware;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class HazardWeatherBriefAuthorizationTests
{
    [Fact]
    public async Task HazardBriefRequiresItsOwnTabAndReportGenerationPermissions()
    {
        var method = typeof(LlmController).GetMethod(nameof(LlmController.HazardWeatherBrief))!;
        var filters = method.GetCustomAttributes(inherit: true).OfType<IAuthorizationFilter>().ToArray();

        Assert.Equal(
            "tab.regional-grid.hazard",
            Permission(await AuthorizeAsync(User(["page.regional-grid", "reports.generate"]), filters)));
        Assert.Equal(
            "reports.generate",
            Permission(await AuthorizeAsync(User(["page.regional-grid", "tab.regional-grid.hazard"]), filters)));
        Assert.Equal(
            "tab.regional-grid.hazard",
            Permission(await AuthorizeAsync(User(["page.regional-grid", "tab.regional-grid.executive", "reports.generate"]), filters)));
        Assert.Null(await AuthorizeAsync(
            User(["page.regional-grid", "tab.regional-grid.hazard", "reports.generate"]), filters));
    }

    private static async Task<IActionResult?> AuthorizeAsync(AuthenticatedUser user, IEnumerable<IAuthorizationFilter> filters)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/llm/hazard-weather-brief";
        context.Request.Method = "POST";
        context.Request.Headers["Authorization"] = "Bearer test-token";
        await new SessionAuthenticationMiddleware(_ => Task.CompletedTask, NullLogger<SessionAuthenticationMiddleware>.Instance)
            .InvokeAsync(context, new StubSessionResolver(user));
        var filterContext = new AuthorizationFilterContext(new ActionContext(context, new RouteData(), new ActionDescriptor()), []);
        foreach (var filter in filters)
        {
            filter.OnAuthorization(filterContext);
            if (filterContext.Result is not null) break;
        }
        return filterContext.Result;
    }

    private static string? Permission(IActionResult? result)
    {
        var body = JsonSerializer.SerializeToElement(Assert.IsType<ObjectResult>(result).Value);
        return body.GetProperty("detail").GetProperty("permission").GetString();
    }

    private static AuthenticatedUser User(IEnumerable<string> permissions) =>
        new(5, "operator", ["custom"], new EffectiveAccess(permissions, ["NOC"]));

    private sealed class StubSessionResolver(AuthenticatedUser user) : IUserSessionResolver
    {
        public Task<AuthenticatedUser?> ResolveAsync(string token, CancellationToken cancellationToken) =>
            Task.FromResult<AuthenticatedUser?>(user);
    }
}
