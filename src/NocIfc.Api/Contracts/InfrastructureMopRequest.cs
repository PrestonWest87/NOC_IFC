using System.Text.Json.Serialization;

namespace NocIfc.Api.Contracts;

/// <summary>Body of <c>POST /dashboard/infrastructure-mops</c>; validated by <c>IntrusiveMopCommands</c>.</summary>
public sealed class InfrastructureMopRequest
{
    [JsonPropertyName("work_orders")]
    public string? WorkOrders { get; init; }

    [JsonPropertyName("summary")]
    public string? Summary { get; init; }

    [JsonPropertyName("level")]
    public string? Level { get; init; }

    /// <summary>Central calendar date, YYYY-MM-DD.</summary>
    [JsonPropertyName("date")]
    public string? Date { get; init; }

    [JsonPropertyName("description")]
    public string? Description { get; init; }

    /// <summary>The Fiber Maintenance Notification this MOP was suggested from, when added from a suggestion.</summary>
    [JsonPropertyName("source_email_id")]
    public int? SourceEmailId { get; init; }
}
