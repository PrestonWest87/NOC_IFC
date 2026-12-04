using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Api.Contracts;
using NocIfc.Api.Controllers;
using NocIfc.Api.Middleware;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Resources;
using NocIfc.Domain.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class ResourcesControllerTests : IDisposable
{
    private static readonly AuthenticatedUser Viewer = new(8, "dispatcher", "analyst", ["Resource Management"], [], []);
    private static readonly AuthenticatedUser NoGrant = new(9, "operator", "analyst", ["Global Dashboards"], [], []);
    private static readonly AuthenticatedUser Admin = new(1, "admin", "admin", [], [], []);

    private readonly string _databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-resources-api-{Guid.NewGuid():N}.db");

    public void Dispose() => File.Delete(_databasePath);

    [Theory]
    [InlineData(nameof(ResourcesController.GetEquipment))]
    [InlineData(nameof(ResourcesController.GetPersonnel))]
    [InlineData(nameof(ResourcesController.GetHomeBase))]
    public async Task ReadsNeedThePageGrantOnly(string action)
    {
        Assert.Null(await AuthorizeAsync(action, Viewer));
        Assert.Null(await AuthorizeAsync(action, Admin));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, NoGrant))?.StatusCode);
    }

    [Theory]
    [InlineData(nameof(ResourcesController.CreateEquipment))]
    [InlineData(nameof(ResourcesController.UpdateEquipment))]
    [InlineData(nameof(ResourcesController.DeleteEquipment))]
    [InlineData(nameof(ResourcesController.CreatePersonnel))]
    [InlineData(nameof(ResourcesController.UpdatePersonnel))]
    [InlineData(nameof(ResourcesController.DeletePersonnel))]
    [InlineData(nameof(ResourcesController.SetHomeBase))]
    public async Task WritesNeedAnAdministrator(string action)
    {
        Assert.Null(await AuthorizeAsync(action, Admin));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, Viewer))?.StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, NoGrant))?.StatusCode);
    }

    [Fact]
    public async Task WritesMapErrorsToStatusCodesAndResolveTechLocation()
    {
        DatabaseMigrator.Migrate(_databasePath);
        using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={_databasePath};Pooling=False"))
        {
            connection.Open();
            using var user = connection.CreateCommand();
            user.CommandText = """
                INSERT INTO users (id, username, account_type, is_active, created_at) VALUES (1, 'admin', 'individual', 1, '2026-12-01 00:00:00.000000');
                INSERT INTO monitored_locations (id, name, lat, lon) VALUES (7, 'North Yard', 34, -92);
                """;
            user.ExecuteNonQuery();
        }
        using (var context = NocIfcDbContext.Create(_databasePath))
        {
            context.SystemConfigs.Add(new NocIfc.Infrastructure.Persistence.EntityFramework.Entities.SystemConfig());
            context.SaveChanges();
        }
        var controller = await ControllerAsync(Admin);

        var invalid = await controller.CreateEquipment(
            new EquipmentRequest { Name = "Gen", Category = "MOBILE_GENERATOR", Status = "DEPLOYED", StatusDescription = "x" },
            CancellationToken.None);
        Assert.IsType<UnprocessableEntityObjectResult>(invalid);

        var tech = Assert.IsType<PersonnelResponse>(Assert.IsType<ObjectResult>(await controller.CreatePersonnel(
            new PersonnelRequest { Name = "Pat Tech", Contact = "501-555-0101", Status = "AVAILABLE" },
            CancellationToken.None)).Value);
        Assert.Equal("LR Campus", tech.SiteName);
        var installed = Assert.IsType<EquipmentResponse>(Assert.IsType<ObjectResult>(await controller.CreateEquipment(new EquipmentRequest
        {
            Name = "Static 1", Category = "STATIC_GENERATOR", Status = "READY", StatusDescription = "Installed",
            LocationKind = "SITE", SiteId = 7, IsPermanent = true,
        }, CancellationToken.None)).Value);
        Assert.Equal(("North Yard (permanently installed)", true), (installed.Location.Label, installed.IsPermanent));
        Assert.IsType<OkObjectResult>(await controller.DeleteEquipment(installed.Id, CancellationToken.None));

        var created = Assert.IsType<ObjectResult>(await controller.CreateEquipment(new EquipmentRequest
        {
            Name = "Gen 1", Category = "MOBILE_GENERATOR", Status = "DEPLOYED",
            StatusDescription = "Riding with Pat", LocationKind = "TECH", TechId = tech.Id,
        }, CancellationToken.None));
        Assert.Equal(StatusCodes.Status201Created, created.StatusCode);
        var equipment = Assert.IsType<EquipmentResponse>(created.Value);
        Assert.Equal("With Pat Tech (LR Campus)", equipment.Location.Label);

        var home = Assert.IsType<HomeBaseResponse>(Assert.IsType<OkObjectResult>(
            await controller.SetHomeBase(new HomeBaseRequest { SiteId = 7 }, CancellationToken.None)).Value);
        Assert.Equal("North Yard", home.Name);
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.SetHomeBase(new HomeBaseRequest { SiteId = 999 }, CancellationToken.None));

        // Deleting the tech returns the equipment to the home base, now labelled with the chosen site.
        Assert.IsType<OkObjectResult>(await controller.DeletePersonnel(tech.Id, CancellationToken.None));
        var returned = Assert.Single(Assert.IsType<EquipmentResponse[]>(Assert.IsType<OkObjectResult>(
            await controller.GetEquipment(CancellationToken.None)).Value));
        Assert.Equal(("CAMPUS", "North Yard", (int?)7, "NOT_READY"),
            (returned.Location.Kind, returned.Location.Label, returned.Location.SiteId, returned.Status));
        Assert.IsType<NotFoundObjectResult>(await controller.DeleteEquipment(9999, CancellationToken.None));
        Assert.IsType<NotFoundObjectResult>(await controller.UpdatePersonnel(9999,
            new PersonnelRequest { Name = "x", Contact = "y", Status = "AVAILABLE" }, CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.CreatePersonnel(
            new PersonnelRequest { Name = "x", Contact = "y", Status = "AVAILABLE", SiteKind = "SITE", SiteId = 424242 },
            CancellationToken.None));
        Assert.IsType<OkObjectResult>(await controller.DeleteEquipment(equipment.Id, CancellationToken.None));
    }

    /// <summary>Runs the controller- and action-level authorization attributes the framework would run.</summary>
    private static async Task<ObjectResult?> AuthorizeAsync(string action, AuthenticatedUser user)
    {
        var context = await AuthenticatedContext(user);
        var filter = new AuthorizationFilterContext(new ActionContext(context, new RouteData(), new ActionDescriptor()), []);
        var method = typeof(ResourcesController).GetMethod(action)!;
        var filters = typeof(ResourcesController).GetCustomAttributes(inherit: true)
            .Concat(method.GetCustomAttributes(inherit: true))
            .OfType<IAuthorizationFilter>();
        foreach (var authorization in filters)
        {
            authorization.OnAuthorization(filter);
            if (filter.Result is not null) break;
        }
        return filter.Result as ObjectResult;
    }

    private async Task<ResourcesController> ControllerAsync(AuthenticatedUser user) => new(
        new ResourceCommands(new SqliteResourceStore(new SqliteConnectionFactory($"sqlite:///{_databasePath}"))))
    {
        ControllerContext = new ControllerContext { HttpContext = await AuthenticatedContext(user) },
    };

    private static async Task<DefaultHttpContext> AuthenticatedContext(AuthenticatedUser user)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/resources/equipment";
        context.Request.Headers.Authorization = "Bearer test-token";
        await new SessionAuthenticationMiddleware(_ => Task.CompletedTask, NullLogger<SessionAuthenticationMiddleware>.Instance)
            .InvokeAsync(context, new StubSessionResolver(user));
        return context;
    }

    private sealed class StubSessionResolver(AuthenticatedUser user) : IUserSessionResolver
    {
        public Task<AuthenticatedUser?> ResolveAsync(string token, CancellationToken cancellationToken) =>
            Task.FromResult<AuthenticatedUser?>(user);
    }
}
