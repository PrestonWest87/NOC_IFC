using System;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class ThreatSourceSyncState
{
    public string SourceKey { get; set; } = string.Empty;

    public string SourceKind { get; set; } = string.Empty;

    public DateTime LastAttemptAt { get; set; }

    public DateTime? LastSuccessAt { get; set; }

    public string? LastFailureKind { get; set; }

    public int? LastHttpStatus { get; set; }

    public int? LastDurationMs { get; set; }

    public int? ItemsSeen { get; set; }

    public int? ItemsAdded { get; set; }
}
