using NocIfc.Tests;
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
    private static readonly string[] AllTabs = ["tab.resources.board", "tab.resources.brief", "tab.resources.equipment", "tab.resources.personnel"];
    private static readonly AuthenticatedUser Viewer = TestIdentity.User(8, "viewer", "analyst", ["Resource Allocation"], AllTabs, []);
    private static readonly AuthenticatedUser BriefOnly = TestIdentity.User(12, "brief", "analyst", ["Resource Allocation"], ["tab.resources.brief", "reports.generate"], []);
    private static readonly AuthenticatedUser EquipmentOnly = TestIdentity.User(13, "equipment", "analyst", ["Resource Allocation"], ["tab.resources.equipment", "reports.generate"], []);
    private static readonly AuthenticatedUser SettingsArea = TestIdentity.User(14, "settings", "analyst", [], ["resources.settings.manage"], []);
    private static readonly AuthenticatedUser Allocator = TestIdentity.User(10, "allocator", "analyst", ["Resource Allocation"], ["Action: Allocate Resources"], []);
    private static readonly AuthenticatedUser Manager = TestIdentity.User(11, "manager", "analyst", ["Resource Allocation"], ["Action: Manage Resources"], []);
    private static readonly AuthenticatedUser NoGrant = TestIdentity.User(9, "operator", "analyst", ["Global Dashboards"], [], []);
    private static readonly AuthenticatedUser Admin = TestIdentity.User(1, "admin", "admin", [], [], []);

    private readonly string _databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-resources-api-{Guid.NewGuid():N}.db");

    public void Dispose() => File.Delete(_databasePath);

    [Theory]
    [InlineData(nameof(ResourcesController.GetEquipment))]
    [InlineData(nameof(ResourcesController.GetPersonnel))]
    [InlineData(nameof(ResourcesController.GetSites))]
    [InlineData(nameof(ResourcesController.GetEquipmentCategories))]
    [InlineData(nameof(ResourcesController.GetRules))]
    public async Task RecordReadsNeedARecordsTabOrTheSettingsArea(string action)
    {
        Assert.Null(await AuthorizeAsync(action, Viewer));
        Assert.Null(await AuthorizeAsync(action, EquipmentOnly));
        Assert.Null(await AuthorizeAsync(action, SettingsArea));
        Assert.Null(await AuthorizeAsync(action, Admin));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, BriefOnly))?.StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, NoGrant))?.StatusCode);
    }

    [Fact]
    public async Task ReadinessNeedsTheBoardTab()
    {
        Assert.Null(await AuthorizeAsync(nameof(ResourcesController.GetReadiness), Viewer));
        Assert.Null(await AuthorizeAsync(nameof(ResourcesController.GetReadiness), Admin));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(nameof(ResourcesController.GetReadiness), EquipmentOnly))?.StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(nameof(ResourcesController.GetReadiness), NoGrant))?.StatusCode);
    }

    [Fact]
    public async Task HomeBaseReadOpensWithAnyTabOrTheSettingsArea()
    {
        foreach (var user in new[] { Viewer, BriefOnly, EquipmentOnly, SettingsArea, Admin })
        {
            Assert.Null(await AuthorizeAsync(nameof(ResourcesController.GetHomeBase), user));
        }
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(nameof(ResourcesController.GetHomeBase), NoGrant))?.StatusCode);
    }

    [Theory]
    [InlineData(nameof(ResourcesController.GetReadinessBrief))]
    [InlineData(nameof(ResourcesController.GetReadinessBriefStatus))]
    public async Task ReadinessBriefReadsNeedTheBriefTab(string action)
    {
        Assert.Null(await AuthorizeAsync(action, BriefOnly));
        Assert.Null(await AuthorizeAsync(action, Admin));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, EquipmentOnly))?.StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, SettingsArea))?.StatusCode);
    }

    [Fact]
    public async Task ReadinessBriefGenerationNeedsTheBriefTabAndGenerateReports()
    {
        const string action = nameof(ResourcesController.GenerateReadinessBrief);
        Assert.Null(await AuthorizeAsync(action, BriefOnly));
        Assert.Null(await AuthorizeAsync(action, Admin));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, EquipmentOnly))?.StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, Manager))?.StatusCode);
    }

    [Theory]
    [InlineData(nameof(ResourcesController.CreateEquipment))]
    [InlineData(nameof(ResourcesController.UpdateEquipment))]
    [InlineData(nameof(ResourcesController.DeleteEquipment))]
    [InlineData(nameof(ResourcesController.CreatePersonnel))]
    [InlineData(nameof(ResourcesController.UpdatePersonnel))]
    [InlineData(nameof(ResourcesController.DeletePersonnel))]
    public async Task RecordEditsNeedManageResources(string action)
    {
        Assert.Null(await AuthorizeAsync(action, Admin));
        Assert.Null(await AuthorizeAsync(action, Manager));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, Allocator))?.StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, Viewer))?.StatusCode);
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, NoGrant))?.StatusCode);
    }

    [Theory]
    [InlineData(nameof(ResourcesController.AssignEquipment))]
    [InlineData(nameof(ResourcesController.AssignPersonnel))]
    [InlineData(nameof(ResourcesController.SetSiteStatus))]
    public async Task AssignmentsNeedAllocateOrManageResources(string action)
    {
        Assert.Null(await AuthorizeAsync(action, Admin));
        Assert.Null(await AuthorizeAsync(action, Allocator));
        Assert.Null(await AuthorizeAsync(action, Manager));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, Viewer))?.StatusCode);
    }

    [Theory]
    [InlineData(nameof(ResourcesController.CreateEquipmentCategory))]
    [InlineData(nameof(ResourcesController.RenameEquipmentCategory))]
    [InlineData(nameof(ResourcesController.DeleteEquipmentCategory))]
    public async Task EquipmentTypeChangesNeedTheSettingsArea(string action)
    {
        Assert.Null(await AuthorizeAsync(action, Admin));
        Assert.Null(await AuthorizeAsync(action, SettingsArea));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(action, Manager))?.StatusCode);
    }

    [Fact]
    public async Task HomeBaseNeedsTheSettingsArea()
    {
        Assert.Null(await AuthorizeAsync(nameof(ResourcesController.SetHomeBase), Admin));
        Assert.Null(await AuthorizeAsync(nameof(ResourcesController.SetHomeBase), SettingsArea));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(nameof(ResourcesController.SetHomeBase), Manager))?.StatusCode);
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
        var futureUtc = DateTime.UtcNow.AddDays(30);
        futureUtc = new DateTime(futureUtc.Ticks / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute, DateTimeKind.Utc);
        var offDutyUntil = DateTime.SpecifyKind(
            TimeZoneInfo.ConvertTimeFromUtc(futureUtc, TimeZoneInfo.FindSystemTimeZoneById("America/Chicago")),
            DateTimeKind.Unspecified);

        var invalid = await controller.CreateEquipment(
            new EquipmentRequest { Name = "Gen", Category = "MOBILE_GENERATOR", Status = "DEPLOYED", StatusDescription = "x" },
            CancellationToken.None);
        Assert.IsType<UnprocessableEntityObjectResult>(invalid);

        var tech = Assert.IsType<PersonnelResponse>(Assert.IsType<ObjectResult>(await controller.CreatePersonnel(
            new PersonnelRequest { Name = "Pat Tech", Phone = "501-555-0101", Status = "OFF_DUTY", OffDutyUntil = offDutyUntil },
            CancellationToken.None)).Value);
        Assert.Equal("LR Campus", tech.SiteName);
        Assert.Equal(offDutyUntil, tech.OffDutyUntil);

        var rescheduledUntil = offDutyUntil.AddDays(1);
        var rescheduled = Assert.IsType<PersonnelResponse>(Assert.IsType<OkObjectResult>(await controller.AssignPersonnel(tech.Id,
            new PersonnelAssignmentRequest
            {
                Status = "OFF_DUTY", SiteKind = "CAMPUS", OffDutyUntil = rescheduledUntil,
            }, CancellationToken.None)).Value);
        Assert.Equal(rescheduledUntil, rescheduled.OffDutyUntil);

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

        var remote = Assert.IsType<PersonnelResponse>(Assert.IsType<OkObjectResult>(await controller.AssignPersonnel(tech.Id,
            new PersonnelAssignmentRequest { Status = "AVAILABLE", SiteKind = "REMOTE" }, CancellationToken.None)).Value);
        Assert.Equal(("AVAILABLE", "REMOTE", (int?)null, "Remote"),
            (remote.Status, remote.SiteKind, remote.SiteId, remote.SiteName));
        var withRemoteTech = Assert.Single(Assert.IsType<EquipmentResponse[]>(Assert.IsType<OkObjectResult>(
            await controller.GetEquipment(CancellationToken.None)).Value));
        Assert.Equal(("REMOTE", (int?)null, "Remote", "With Pat Tech (Remote)"),
            (withRemoteTech.Location.SiteKind, withRemoteTech.Location.SiteId, withRemoteTech.Location.SiteName, withRemoteTech.Location.Label));

        // Allocating moves the tech (and the equipment riding with them) without touching name or contact.
        var moved = Assert.IsType<PersonnelResponse>(Assert.IsType<OkObjectResult>(await controller.AssignPersonnel(tech.Id,
            new PersonnelAssignmentRequest { Status = "EN_ROUTE", SiteKind = "SITE", SiteId = 7 }, CancellationToken.None)).Value);
        Assert.Equal(("Pat Tech", "501-555-0101", "EN_ROUTE", "North Yard"), (moved.Name, moved.Phone, moved.Status, moved.SiteName));
        Assert.Null(moved.OffDutyUntil);
        var riding = Assert.Single(Assert.IsType<EquipmentResponse[]>(Assert.IsType<OkObjectResult>(
            await controller.GetEquipment(CancellationToken.None)).Value));
        Assert.Equal("With Pat Tech (North Yard)", riding.Location.Label);
        var dropped = Assert.IsType<EquipmentResponse>(Assert.IsType<OkObjectResult>(await controller.AssignEquipment(equipment.Id,
            new EquipmentAssignmentRequest { Status = "DEPLOYED", StatusDescription = "Left at site", LocationKind = "SITE", SiteId = 7 },
            CancellationToken.None)).Value);
        Assert.Equal(("Gen 1", "MOBILE_GENERATOR", "North Yard"), (dropped.Name, dropped.Category, dropped.Location.Label));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.AssignEquipment(equipment.Id,
            new EquipmentAssignmentRequest { Status = "DEPLOYED", StatusDescription = "x", LocationKind = "CAMPUS" }, CancellationToken.None));
        Assert.IsType<NotFoundObjectResult>(await controller.AssignPersonnel(9999,
            new PersonnelAssignmentRequest { Status = "AVAILABLE" }, CancellationToken.None));
        Assert.IsType<OkObjectResult>(await controller.AssignEquipment(equipment.Id,
            new EquipmentAssignmentRequest { Status = "DEPLOYED", StatusDescription = "Riding with Pat", LocationKind = "TECH", TechId = tech.Id },
            CancellationToken.None));

        var home = Assert.IsType<HomeBaseResponse>(Assert.IsType<OkObjectResult>(
            await controller.SetHomeBase(new HomeBaseRequest { SiteId = 7 }, CancellationToken.None)).Value);
        Assert.Equal("North Yard", home.Name);
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.SetHomeBase(new HomeBaseRequest { SiteId = 999 }, CancellationToken.None));

        // Deleting the tech returns the equipment to the home base, now labelled with the chosen site.
        Assert.IsType<OkObjectResult>(await controller.DeletePersonnel(tech.Id, CancellationToken.None));
        var returned = Assert.Single(Assert.IsType<EquipmentResponse[]>(Assert.IsType<OkObjectResult>(
            await controller.GetEquipment(CancellationToken.None)).Value));
        Assert.Equal(("CAMPUS", "North Yard", (int?)7, "MAINTENANCE"),
            (returned.Location.Kind, returned.Location.Label, returned.Location.SiteId, returned.Status));
        Assert.IsType<NotFoundObjectResult>(await controller.DeleteEquipment(9999, CancellationToken.None));
        Assert.IsType<NotFoundObjectResult>(await controller.UpdatePersonnel(9999,
            new PersonnelRequest { Name = "x", Email = "x@example.com", Status = "AVAILABLE" }, CancellationToken.None));
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.CreatePersonnel(
            new PersonnelRequest { Name = "x", Email = "x@example.com", Status = "AVAILABLE", SiteKind = "SITE", SiteId = 424242 },
            CancellationToken.None));
        Assert.IsType<OkObjectResult>(await controller.DeleteEquipment(equipment.Id, CancellationToken.None));
    }

    [Fact]
    public async Task SitesAreFiberOnlyAndKeepTheirOwnStatus()
    {
        DatabaseMigrator.Migrate(_databasePath);
        using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={_databasePath};Pooling=False"))
        {
            connection.Open();
            using var seed = connection.CreateCommand();
            seed.CommandText = """
                INSERT INTO users (id, username, account_type, is_active, created_at) VALUES (1, 'admin', 'individual', 1, '2026-12-01 00:00:00.000000');
                INSERT INTO monitored_locations (id, name, lat, lon, loc_type) VALUES
                    (1, 'Hut A', 34, -92, 'Fiber Hut'), (2, 'Cab B', 34, -92, 'fiber cabinet'), (3, 'Office', 34, -92, 'Field Office');
                INSERT INTO solarwinds_alerts (node_name, mapped_location, status) VALUES ('rtr-a', 'Hut A', 'Down');
                """;
            seed.ExecuteNonQuery();
        }
        var controller = await ControllerAsync(Admin);
        var category = Assert.IsType<EquipmentCategoryResponse>(Assert.IsType<ObjectResult>(await controller.CreateEquipmentCategory(
            new EquipmentCategoryRequest { Label = "Test generator" }, CancellationToken.None)).Value);
        var equipment = Assert.IsType<EquipmentResponse>(Assert.IsType<ObjectResult>(await controller.CreateEquipment(
            new EquipmentRequest
            {
                Name = "Failed generator",
                Category = category.Key,
                Status = "FAILED",
                StatusDescription = "Failed during the site test.",
                LocationKind = "SITE",
                SiteId = 1,
            }, CancellationToken.None)).Value);
        async Task<ResourceSiteResponse[]> SiteResponses() => Assert.IsType<ResourceSiteResponse[]>(Assert.IsType<OkObjectResult>(
            await controller.GetSites(CancellationToken.None)).Value);
        async Task<string[]> Sites() => (await SiteResponses()).Select(site => $"{site.Name}:{site.Status}").ToArray();

        // The SolarWinds alert does not change site status; failed equipment derives a degraded status.
        Assert.Equal(["Cab B:GOOD", "Hut A:DEGRADED"], await Sites());
        // An operator's GOOD cannot hide failed equipment: the site shows the worse of the two.
        var manual = Assert.IsType<ResourceSiteResponse>(Assert.IsType<OkObjectResult>(await controller.SetSiteStatus(
            1, new ResourceSiteStatusRequest { Status = "good" }, CancellationToken.None)).Value);
        Assert.Equal(("DEGRADED", "GOOD", "DEGRADED", "admin"), (manual.Status, manual.ManualStatus, manual.EquipmentStatus, manual.StatusUpdatedBy));

        Assert.IsType<OkObjectResult>(await controller.AssignEquipment(equipment.Id, new EquipmentAssignmentRequest
        {
            Status = "READY",
            StatusDescription = "Returned to service.",
            LocationKind = "SITE",
            SiteId = 1,
        }, CancellationToken.None));
        Assert.Equal(["Cab B:GOOD", "Hut A:GOOD"], await Sites());

        // An operator can degrade a site whose equipment is all ready, with a comment saying why.
        var set = Assert.IsType<ResourceSiteResponse>(Assert.IsType<OkObjectResult>(await controller.SetSiteStatus(
            2, new ResourceSiteStatusRequest { Status = "degraded", Note = "  Utility work upstream  " }, CancellationToken.None)).Value);
        Assert.Equal(("DEGRADED", "GOOD", "Utility work upstream", "admin"), (set.Status, set.EquipmentStatus, set.StatusNote, set.StatusUpdatedBy));
        Assert.Equal(["Cab B:DEGRADED", "Hut A:GOOD"], await Sites());

        // Equipment changes never clear an operator's status.
        Assert.IsType<OkObjectResult>(await controller.SetSiteStatus(1, new ResourceSiteStatusRequest { Status = "DOWN" }, CancellationToken.None));
        Assert.IsType<OkObjectResult>(await controller.AssignEquipment(equipment.Id, new EquipmentAssignmentRequest
        {
            Status = "FAILED",
            StatusDescription = "Failed again.",
            LocationKind = "SITE",
            SiteId = 1,
        }, CancellationToken.None));
        var down = (await SiteResponses()).Single(site => site.Name == "Hut A");
        Assert.Equal(("DOWN", "DOWN", "DEGRADED", (string?)null), (down.Status, down.ManualStatus, down.EquipmentStatus, down.StatusNote));

        var readiness = Assert.IsType<ResourceReadinessResponse>(Assert.IsType<OkObjectResult>(await controller.GetReadiness(CancellationToken.None)).Value);
        Assert.Equal((0.5, 2), (readiness.Sites.Points, readiness.Sites.Total)); // DOWN 0 + DEGRADED 0.5
        Assert.IsType<UnprocessableEntityObjectResult>(await controller.SetSiteStatus(
            1, new ResourceSiteStatusRequest { Status = "DOWN", Note = new string('x', ResourceCommands.MaxSiteNoteLength + 1) }, CancellationToken.None));

        Assert.IsType<UnprocessableEntityObjectResult>(await controller.SetSiteStatus(1, new ResourceSiteStatusRequest { Status = "ticketed" }, CancellationToken.None));
        Assert.IsType<NotFoundObjectResult>(await controller.SetSiteStatus(3, new ResourceSiteStatusRequest { Status = "DOWN" }, CancellationToken.None));
        Assert.Null(await AuthorizeAsync(nameof(ResourcesController.SetSiteStatus), Allocator));
        Assert.Equal(StatusCodes.Status403Forbidden, (await AuthorizeAsync(nameof(ResourcesController.SetSiteStatus), Viewer))?.StatusCode);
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
