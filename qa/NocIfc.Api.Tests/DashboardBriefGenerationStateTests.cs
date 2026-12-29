using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Api.Services;
using NocIfc.Infrastructure.BackupRestore;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class DashboardBriefGenerationStateTests
{
    [Fact]
    public async Task ReusesAnActiveGenerationForRepeatedStartsOfTheSameBrief()
    {
        var directory = Directory.CreateTempSubdirectory("noc-brief-state-");
        var scopeFactory = new BlockingScopeFactory();
        try
        {
            var databasePath = Path.Combine(directory.FullName, "database.sqlite");
            using (File.Create(databasePath)) { }

            var restoreControl = new SqliteRestoreMaintenanceControl(
                new SqliteConnectionFactory($"sqlite:///{databasePath}"));
            var state = new DashboardBriefGenerationState(
                scopeFactory,
                restoreControl,
                NullLogger<DashboardBriefGenerationState>.Instance);

            var firstGeneration = state.StartGlobal();
            await scopeFactory.ScopeCreationStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var repeatedGeneration = state.StartGlobal();

            Assert.Equal(firstGeneration, repeatedGeneration);
            Assert.Equal(1, restoreControl.ActiveApiBackgroundWriters);

            scopeFactory.ReleaseScopeCreation();
            for (var attempt = 0; attempt < 100 && restoreControl.ActiveApiBackgroundWriters != 0; attempt++)
            {
                await Task.Delay(10);
            }

            Assert.Equal(0, restoreControl.ActiveApiBackgroundWriters);
            Assert.Equal("error", state.GetProgress(firstGeneration)?.Stage);
        }
        finally
        {
            scopeFactory.ReleaseScopeCreation();
            directory.Delete(recursive: true);
        }
    }

    private sealed class BlockingScopeFactory : IServiceScopeFactory
    {
        private readonly TaskCompletionSource _releaseScopeCreation =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource ScopeCreationStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IServiceScope CreateScope()
        {
            ScopeCreationStarted.TrySetResult();
            _releaseScopeCreation.Task.GetAwaiter().GetResult();
            return new EmptyScope();
        }

        public void ReleaseScopeCreation() => _releaseScopeCreation.TrySetResult();
    }

    private sealed class EmptyScope : IServiceScope, IAsyncDisposable
    {
        public IServiceProvider ServiceProvider { get; } = new EmptyServiceProvider();

        public void Dispose()
        {
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class EmptyServiceProvider : IServiceProvider
    {
        public object? GetService(Type serviceType) => null;
    }
}
