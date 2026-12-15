using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class GeojsonCache
{
    public string FeedName { get; set; } = null!;

    public string? Data { get; set; }

    public DateTime? UpdatedAt { get; set; }

    public DateTime? LastAttemptAt { get; set; }

    public DateTime? LastSuccessAt { get; set; }

    public string? LastError { get; set; }

    public int? LastHttpStatus { get; set; }

    public int? LastDurationMs { get; set; }

    public DateTime? RetryAfterAt { get; set; }

    public string? Etag { get; set; }

    public string? LastModified { get; set; }

    public int? FeatureCount { get; set; }

    public string? CoverageSummary { get; set; }
}
