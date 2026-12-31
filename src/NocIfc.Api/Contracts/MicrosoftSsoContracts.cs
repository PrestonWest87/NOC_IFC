using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace NocIfc.Api.Contracts;

public sealed record MicrosoftSsoExchangeRequest
{
    [JsonPropertyName("code")]
    [Required]
    [StringLength(43, MinimumLength = 43)]
    public string? Code { get; init; }
}

public sealed record MicrosoftSsoLinkRequest
{
    [JsonPropertyName("code")]
    [Required]
    [StringLength(43, MinimumLength = 43)]
    public string? Code { get; init; }

    [JsonPropertyName("username")]
    [Required]
    [StringLength(254)]
    public string? Username { get; init; }

    [JsonPropertyName("password")]
    [Required]
    [StringLength(1024)]
    public string? Password { get; init; }
}
