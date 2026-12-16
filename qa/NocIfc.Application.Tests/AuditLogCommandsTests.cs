using NocIfc.Tests;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class AuditLogCommandsTests
{
    [Fact]
    public async Task RecordsPageAndTabForAnAuthorizedUser()
    {
        var store = new RecordingAuditLogStore();
        var commands = new AuditLogCommands(store);
        var actor = TestIdentity.User(7, "operator", "analyst", ["Global Dashboards"],
            ["Tab: Dashboards -> Operational"], []);

        await commands.RecordPageViewAsync(actor,
            new("Global Dashboards", "/", "operational", "Operational", "tab.dashboards.operational"),
            CancellationToken.None);

        Assert.Equal(7, store.ActorUserId);
        Assert.Equal(new AuditPageView("Global Dashboards", "/", "operational", "Operational", "tab.dashboards.operational"), store.View);
    }

    [Fact]
    public async Task DoesNotRecordPagesOrTabsTheUserCannotOpen()
    {
        var store = new RecordingAuditLogStore();
        var commands = new AuditLogCommands(store);
        var actor = TestIdentity.User(7, "operator", "analyst", ["Global Dashboards"], [], []);

        var pageDenied = await Assert.ThrowsAsync<AuditPermissionDeniedException>(() => commands.RecordPageViewAsync(actor,
            new("Settings & Admin", "/admin", "audit-log", "Audit Log", "tab.admin.audit-log"), CancellationToken.None));
        Assert.Equal("page", pageDenied.Scope);

        var tabDenied = await Assert.ThrowsAsync<AuditPermissionDeniedException>(() => commands.RecordPageViewAsync(actor,
            new("Global Dashboards", "/", "operational", "Operational", "tab.dashboards.operational"), CancellationToken.None));
        Assert.Equal("tab", tabDenied.Scope);

        var restrictedTabDenied = await Assert.ThrowsAsync<AuditPermissionDeniedException>(() => commands.RecordPageViewAsync(
            TestIdentity.User(7, "operator", "analyst", ["page.dashboards", "page.operational-email"], [], []),
            new("Operational Email", "/operational-email", "templates", "Template defaults", null), CancellationToken.None));
        Assert.Equal("action", restrictedTabDenied.Scope);
        Assert.Equal("email.templates.manage", restrictedTabDenied.Permission);

        var displayAccountDenied = await Assert.ThrowsAsync<AuditPermissionDeniedException>(() => commands.RecordPageViewAsync(actor with
        {
            AccountType = "display",
        }, new("Account settings", "/account", "recovery", "Recovery email", null), CancellationToken.None));
        Assert.Equal("tab", displayAccountDenied.Scope);
        Assert.Null(store.View);
    }

    [Fact]
    public async Task RejectsWrongPageRouteAndCrossPageTabGrants()
    {
        var commands = new AuditLogCommands(new RecordingAuditLogStore());
        var actor = TestIdentity.User(7, "operator", "analyst", ["Global Dashboards"],
            ["Tab: Dashboards -> Operational", "Tab: Settings -> Audit Log"], []);

        await Assert.ThrowsAsync<ArgumentException>(() => commands.RecordPageViewAsync(actor,
            new("Global Dashboards", "/admin", "operational", "Operational", "tab.dashboards.operational"), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.RecordPageViewAsync(actor,
            new("Global Dashboards", "/", "audit-log", "Audit Log", "tab.admin.audit-log"), CancellationToken.None));
    }

    [Fact]
    public async Task AdministratorCanRecordAnyCatalogPageAndTab()
    {
        var store = new RecordingAuditLogStore();
        var commands = new AuditLogCommands(store);
        var admin = TestIdentity.User(1, "admin", "administrator", [], [], []);

        await commands.RecordPageViewAsync(admin,
            new("Settings & Admin", "/admin", "resources", "Resource Allocation", null), CancellationToken.None);
        await commands.RecordPageViewAsync(admin,
            new("Settings & Admin", "/admin", "audit-log", "Audit Log", "tab.admin.audit-log"), CancellationToken.None);

        Assert.Equal("Settings & Admin", store.View?.Page);
    }

    private sealed class RecordingAuditLogStore : IAuditLogStore
    {
        public int? ActorUserId { get; private set; }
        public AuditPageView? View { get; private set; }

        public Task RecordPageViewAsync(int actorUserId, AuditPageView view, CancellationToken cancellationToken)
        {
            ActorUserId = actorUserId;
            View = view;
            return Task.CompletedTask;
        }

        public Task<AuditLogPage> GetPageAsync(int? beforeId, int pageSize, AuditLogFilter filter, CancellationToken cancellationToken) =>
            Task.FromResult(new AuditLogPage([], null));
    }
}
