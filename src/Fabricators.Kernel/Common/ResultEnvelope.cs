using System.Text.Json.Serialization;

namespace Fabricators.Kernel.Common;

/// <summary>
/// Wire format for all WebAPI responses. The client unwraps this envelope, then
/// reads <c>Value</c> on success or <c>Error</c> on failure.
/// </summary>
public sealed record ResultEnvelope<T>(bool IsSuccess, T? Value, Error? Error)
{
    /// <summary>Request correlation id, set by the HTTP layer on failures and omitted when null.</summary>
    [JsonPropertyName("traceId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TraceId { get; init; }
}
