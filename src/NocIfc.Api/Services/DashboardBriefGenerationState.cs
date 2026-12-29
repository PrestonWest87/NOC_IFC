using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Abstractions.BackupRestore;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Application.Features.Resources;
using NocIfc.Application.Features.Reporting;

namespace NocIfc.Api.Services;

public sealed record InfrastructureBriefGenerationSnapshot(
    BriefGenerationProgress Progress,
    string? Brief,
    DateTime? GeneratedAtUtc);

public sealed class DashboardBriefGenerationState(
    IServiceScopeFactory scopeFactory,
    IRestoreMaintenanceControl restoreControl,
    ILogger<DashboardBriefGenerationState> logger) : IFiberIncidentBriefGenerationTrigger
{
    private readonly ConcurrentDictionary<Guid, BriefGenerationProgress> _progress = new();
    private readonly ConcurrentDictionary<GenerationKey, Guid> _activeGenerations = new();
    private readonly ConcurrentDictionary<Guid, InfrastructureGenerationRecord> _infrastructureGenerations = new();

    public Guid StartUnified() => Start(BriefKind.Unified);

    public Guid StartGlobal() => Start(BriefKind.Global);

    public Guid StartInternal() => Start(BriefKind.Internal);

    public Guid StartReadiness() => Start(BriefKind.Readiness);

    public Guid StartFiberIncident(int incidentId) => Start(BriefKind.FiberIncident, incidentId);

    public Guid StartInfrastructureStability(int ownerUserId, InfrastructureContextScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (ownerUserId <= 0) throw new ArgumentOutOfRangeException(nameof(ownerUserId));
        return Start(
            BriefKind.InfrastructureStability,
            ownerUserId: ownerUserId,
            infrastructureScope: SnapshotScope(scope));
    }

    public BriefGenerationProgress? GetProgress(Guid id) =>
        _progress.TryGetValue(id, out var progress) ? progress : null;

    public InfrastructureBriefGenerationSnapshot? GetInfrastructureProgress(
        Guid id,
        int ownerUserId,
        InfrastructureContextScope scope)
    {
        if (!_infrastructureGenerations.TryGetValue(id, out var generation)
            || generation.OwnerUserId != ownerUserId
            || !string.Equals(generation.ScopeFingerprint, ScopeFingerprint(scope), StringComparison.Ordinal)
            || !_progress.TryGetValue(id, out var progress))
        {
            return null;
        }

        return new(progress, generation.Brief, generation.GeneratedAtUtc);
    }

    private Guid Start(
        BriefKind kind,
        int incidentId = 0,
        int ownerUserId = 0,
        InfrastructureContextScope? infrastructureScope = null)
    {
        var scopeFingerprint = infrastructureScope is null ? "" : ScopeFingerprint(infrastructureScope);
        var key = new GenerationKey(
            kind,
            kind == BriefKind.FiberIncident ? incidentId : 0,
            ownerUserId,
            scopeFingerprint);
        while (true)
        {
            if (_activeGenerations.TryGetValue(key, out var activeId)) return activeId;

            var id = Guid.NewGuid();
            if (!_activeGenerations.TryAdd(key, id)) continue;

            _progress[id] = new BriefGenerationProgress("starting", "Starting generation...", 0, 0, 0, null);
            if (kind == BriefKind.InfrastructureStability)
            {
                _infrastructureGenerations[id] = new InfrastructureGenerationRecord(
                    ownerUserId, scopeFingerprint, null, null);
            }
            if (!restoreControl.TryBeginApiBackgroundWriter())
            {
                _progress[id] = new BriefGenerationProgress(
                    "error", "A database restore is in progress.", 0, 0, 0, "A database restore is in progress.");
                _activeGenerations.TryRemove(key, out _);
                return id;
            }
            _ = Task.Run(() => RunAsync(id, kind, incidentId, infrastructureScope, key));
            return id;
        }
    }

    private async Task RunAsync(
        Guid id,
        BriefKind kind,
        int incidentId,
        InfrastructureContextScope? infrastructureScope,
        GenerationKey key)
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
                BriefKind.InfrastructureStability => await commands.GetRequiredService<InfrastructureStabilityBriefCommands>()
                    .GenerateForDashboardAsync(
                        DateTime.UtcNow,
                        infrastructureScope ?? throw new InvalidOperationException("Infrastructure brief scope is required."),
                        progress => _progress[id] = progress,
                        CancellationToken.None,
                        bypassResponseCache: true),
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
            else if (kind == BriefKind.InfrastructureStability)
            {
                if (result.Brief is null
                    || !_infrastructureGenerations.TryGetValue(id, out var generation))
                {
                    var message = "Infrastructure brief generation completed without a report.";
                    _progress[id] = new BriefGenerationProgress(
                        "error", message, 0, 0, 0, message, GetProgress(id)?.LlmUsage);
                }
                else
                {
                    _infrastructureGenerations[id] = generation with
                    {
                        Brief = result.Brief,
                        GeneratedAtUtc = DateTime.UtcNow,
                    };
                    _progress[id] = new BriefGenerationProgress(
                        "complete",
                        "Infrastructure stability brief generation complete.",
                        0,
                        0,
                        100,
                        null,
                        GetProgress(id)?.LlmUsage);
                }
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

    private static InfrastructureContextScope SnapshotScope(InfrastructureContextScope scope) =>
        scope with
        {
            SiteTypes = scope.SiteTypes is null
                ? null
                : new HashSet<string>(scope.SiteTypes, StringComparer.Ordinal),
            ShiftLogRoles = scope.ShiftLogRoles is null
                ? null
                : new HashSet<string>(scope.ShiftLogRoles, StringComparer.Ordinal),
        };

    private static string ScopeFingerprint(InfrastructureContextScope scope) =>
        JsonSerializer.Serialize(new
        {
            scope.Alerts,
            scope.FiberIncidents,
            scope.Weather,
            scope.OperationalEmails,
            SiteTypes = scope.SiteTypes?.OrderBy(value => value, StringComparer.Ordinal).ToArray(),
            scope.ShiftLogs,
            ShiftLogRoles = scope.ShiftLogRoles?.OrderBy(value => value, StringComparer.Ordinal).ToArray(),
        });

    private sealed record InfrastructureGenerationRecord(
        int OwnerUserId,
        string ScopeFingerprint,
        string? Brief,
        DateTime? GeneratedAtUtc);

    private readonly record struct GenerationKey(
        BriefKind Kind,
        int IncidentId,
        int OwnerUserId,
        string ScopeFingerprint);

    private enum BriefKind
    {
        Unified,
        Global,
        Internal,
        Readiness,
        FiberIncident,
        InfrastructureStability,
    }
}
