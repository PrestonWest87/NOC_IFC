using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class Article
{
    public int Id { get; set; }

    public string? Title { get; set; }

    public string? Link { get; set; }

    public string? Summary { get; set; }

    public DateTime? PublishedDate { get; set; }

    public string? Source { get; set; }

    public double? Score { get; set; }

    public double? ScoreBase { get; set; }

    public int ManualScoreBoost { get; set; }

    public double? LegacyScore { get; set; }

    public string ScoreStatus { get; set; } = "legacy";

    public int? ScoreMethodVersion { get; set; }

    public DateTime? ScoreAssessedAt { get; set; }

    public string? ScoreDetailsJson { get; set; }

    public string? Category { get; set; }

    public string? KeywordsFound { get; set; }

    public bool? IsBubbled { get; set; }

    public string? StoryGroup { get; set; }

    public int? HumanFeedback { get; set; }

    public string? FullContent { get; set; }

    public string? AiBluf { get; set; }

    public bool? IsPinned { get; set; }

    public DateTime? IngestedAt { get; set; }

    public string? EnrichmentStatus { get; set; }

    public int? EnrichmentAttempts { get; set; }

    public string? LastEnrichmentError { get; set; }

    public DateTime? LastEnrichedAt { get; set; }
}
