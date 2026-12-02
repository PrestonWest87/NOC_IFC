using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Controllers;
using NocIfc.Infrastructure.BackupRestore;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class RestoreStatusControllerTests
{
    [Fact]
    public void ActiveStatusReportsPreparationMaintenanceAndCompletionWithoutRequestingUser()
    {
        using var workspace = new TemporaryDirectory();
        var databasePath = Path.Combine(workspace.Path, "database.sqlite");
        using (File.Create(databasePath)) { }
        var control = new SqliteRestoreMaintenanceControl(new SqliteConnectionFactory($"sqlite:///{databasePath}"));
        var controller = new RestoreStatusController(control);
        var request = control.BeginRestore("stage-0123456789abcdef0123456789abcdef.nocbackup", "private-user-name");

        var preparing = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(controller.GetActiveStatus()).Value);
        Assert.True(preparing.GetProperty("active").GetBoolean());
        Assert.Equal("preparing", preparing.GetProperty("state").GetString());
        Assert.False(preparing.TryGetProperty("requested_by", out _));

        control.BeginMaintenance(request.RestoreId);
        var maintenance = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(controller.GetActiveStatus()).Value);
        Assert.Equal("quiescing", maintenance.GetProperty("state").GetString());

        control.FinishRestore(request.RestoreId, "complete", "done");
        var idle = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(controller.GetActiveStatus()).Value);
        Assert.False(idle.GetProperty("active").GetBoolean());
    }

    [Fact]
    public void ActiveStatusKeepsNoticeVisibleIfOnlyMaintenanceFenceRemains()
    {
        using var workspace = new TemporaryDirectory();
        var databasePath = Path.Combine(workspace.Path, "database.sqlite");
        using (File.Create(databasePath)) { }
        var controlDirectory = Path.Combine(workspace.Path, ".restore-control");
        Directory.CreateDirectory(controlDirectory);
        File.WriteAllText(Path.Combine(controlDirectory, "maintenance-active.json"), "{}");
        var controller = new RestoreStatusController(
            new SqliteRestoreMaintenanceControl(new SqliteConnectionFactory($"sqlite:///{databasePath}")));

        var response = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(controller.GetActiveStatus()).Value);

        Assert.True(response.GetProperty("active").GetBoolean());
        Assert.Equal("quiescing", response.GetProperty("state").GetString());
        Assert.Contains("maintenance is active", response.GetProperty("message").GetString());
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("nocifc-restore-status-").FullName;
        public void Dispose() => Directory.Delete(Path, true);
    }
}
