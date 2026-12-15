using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class ExtractedIoc
{
    public int Id { get; set; }

    public int? ArticleId { get; set; }

    public string? IndicatorType { get; set; }

    public string? IndicatorValue { get; set; }

    public string? Context { get; set; }

    public DateTime? DetectedAt { get; set; }
}
