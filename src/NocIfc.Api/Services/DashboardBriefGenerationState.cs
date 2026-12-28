using System.Collections.Concurrent;
using Microsoft.Extensions.DependencyInjection;
using NocIfc.Application.Abstractions.BackupRestore;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Application.Features.Resources;

namespace NocIfc.Api.Services;

public sealed class DashboardBriefGenerationState(
    IServiceScopeFactory scopeFactory,
    IRestoreMaintenanceControl restoreControl,
    ILogger<DashboardBriefGenerationState> logger) : IFiberIncidentBriefGenerationTrigger
{
    private readonly ConcurrentDictionary<Guid, BriefGenerationProgress> _progress = new();
    private readonly ConcurrentDictionary<GenerationKey, Guid> _activeGenerations = new();

    public Guid StartUnified() => Start(BriefKind.Unified);

    public Guid StartGlobal() => Start(BriefKind.Global);

    public Guid StartInternal() => Start(BriefKind.Internal);

    public Guid StartReadiness() => Start(BriefKind.Readiness);

    public Guid StartFiberIncident(int incidentId) => Start(BriefKind.FiberIncident, incidentId);

    public BriefGenerationProgress? GetProgress(Guid id) =>
        _progress.TryGetValue(id, out var progress) ? progress : null;

    private Guid Start(BriefKind kind, int incidentId = 0)
    {
        var key = new GenerationKey(kind, kind == BriefKind.FiberIncident ? incidentId : 0);
        while (true)
        {
            if (_activeGenerations.TryGetValue(key, out var activeId)) return activeId;

            var id = Guid.NewGuid();
            if (!_activeGenerations.TryAdd(key, id)) continue;

            _progress[id] = new BriefGenerationProgress("starting", "Starting generation...", 0, 0, 0, null);
            if (!restoreControl.TryBeginApiBackgroundWriter())
            {
                _progress[id] = new BriefGenerationProgress(
                    "error", "A database restore is in progress.", 0, 0, 0, "A database restore is in progress.");
                _activeGenerations.TryRemove(key, out _);
                return id;
            }
            _ = Task.Run(() => RunAsync(id, kind, incidentId, key));
            return id;
        }
    }

    private async Task RunAsync(Guid id, BriefKind kind, int incidentId, GenerationKey key)
    {
        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var commands = scope.ServiceProvider;
            var result = kind switch
            {
                BriefKind.Unified => await commands.GetRequiredService<UnifiedBriefGenerationCommands>()
                    .GenerateAsync(progress => _progress[id] = progress, CancellationToken.None),
                BriefKind.Global => await commands.GetRequiredService<GlobalBriefGenerationCommands>()
                    .GenerateAsync(
                        progress => _progress[id] = progress,
                        CancellationToken.None,
                        bypassResponseCache: true),
                BriefKind.Internal => await commands.GetRequiredService<InternalBriefGenerationCommands>()
                    .GenerateAsync(progress => _progress[id] = progress, CancellationToken.None),
                BriefKind.Readiness => await commands.GetRequiredService<ReadinessBriefCommands>()
                    .GenerateAsync(progress => _progress[id] = progress, CancellationToken.None),
                BriefKind.FiberIncident => await commands.GetRequiredService<FiberIncidentBriefCommands>()
                    .GenerateAsync(incidentId, progress => _progress[id] = progress, CancellationToken.None),
                _ => throw new InvalidOperationException("Unsupported dashboard brief kind."),
            };
            if (!result.Success)
            {
                var llmUsage = GetProgress(id)?.LlmUsage;
                _progress[id] = new BriefGenerationProgress(
                    "error", result.Message ?? "Brief generation failed.", 0, 0, 0,
                    result.Message ?? "Brief generation failed.",
                    llmUsage);
            }
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Dashboard brief generation {GenerationId} ({BriefKind}) failed.", id, kind);
            var llmUsage = GetProgress(id)?.LlmUsage;
            _progress[id] = new BriefGenerationProgress(
                "error", "Brief generation failed.", 0, 0, 0, "Brief generation failed.", llmUsage);
        }
        finally
        {
            restoreControl.EndApiBackgroundWriter();
            if (_activeGenerations.TryGetValue(key, out var activeId) && activeId == id)
            {
                _activeGenerations.TryRemove(key, out _);
            }
        }
    }

    private readonly record struct GenerationKey(BriefKind Kind, int IncidentId);

    private enum BriefKind
    {
        Unified,
        Global,
        Internal,
        Readiness,
        FiberIncident,
    }
}
