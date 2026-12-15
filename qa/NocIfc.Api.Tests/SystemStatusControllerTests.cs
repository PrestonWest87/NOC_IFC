using NocIfc.Api.Controllers;
using NocIfc.Application.Abstractions.BackupRestore;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class SystemStatusControllerTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 4, 2, 0, 0, TimeSpan.Zero);

    private static RestoreProcessStatus Heartbeat(string state, TimeSpan age) =>
        new("worker", null, state, 0, [], Now - age);

    [Fact]
    public void DescribesProcessHeartbeats()
    {
        Assert.Equal("unknown", SystemStatusController.Describe(null, Now).Status);
        Assert.Equal("ok", SystemStatusController.Describe(Heartbeat("running", TimeSpan.FromSeconds(3)), Now).Status);
        Assert.Equal("paused", SystemStatusController.Describe(Heartbeat("draining", TimeSpan.FromSeconds(3)), Now).Status);
        Assert.Equal("stale", SystemStatusController.Describe(Heartbeat("running", TimeSpan.FromSeconds(45)), Now).Status);
    }
}
