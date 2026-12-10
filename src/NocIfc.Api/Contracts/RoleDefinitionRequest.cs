using System.Text.Json.Serialization;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Contracts;

public sealed class RoleDefinitionRequest
{
    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("permissions")]
    public IReadOnlyList<string?>? Permissions { get; init; } = [];

    [JsonPropertyName("site_types")]
    public IReadOnlyList<string?>? SiteTypes { get; init; } = [];

    public RoleDefinitionInput ToInput() => new(Name, Permissions, SiteTypes);
}
