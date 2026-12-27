using System.Diagnostics.Metrics;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Search;
using Tasselli.Application.Usage;

namespace Tasselli.Search.AspNetCore;

internal static class RouteSupport
{
    public static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    // The meters of the Infrastructure package, by the same names: a refusal
    // the route answers before any service runs is counted here.
    private static readonly Meter SearchMeter = new("Tasselli.Search");
    private static readonly Meter UsageMeter = new("Tasselli.Usage");

    private static readonly Counter<long> SearchRequests =
        SearchMeter.CreateCounter<long>(
            SearchInstruments.Requests,
            description: SearchInstruments.RequestsDescription
        );

    private static readonly Counter<long> UsageRefusals =
        UsageMeter.CreateCounter<long>(
            UsageInstruments.Refusals,
            description: UsageInstruments.RefusalsDescription
        );

    public static void SearchRefused(string code) =>
        SearchRequests.Add(
            1,
            new KeyValuePair<string, object?>(
                "tasselli.search.outcome",
                "refused"
            ),
            new KeyValuePair<string, object?>("error.type", code)
        );

    public static void UsageRefused(string reason) =>
        UsageRefusals.Add(
            1,
            new KeyValuePair<string, object?>("tasselli.usage.reason", reason)
        );

    // A JSON object of at most maximumBytes, read up to its cap and no
    // further. A form post never reaches the routes.
    public static async Task<JsonElement> ReadObjectAsync(
        HttpContext http,
        int maximumBytes
    )
    {
        if (!http.Request.HasJsonContentType())
        {
            throw new BadHttpRequestException("JSON required.");
        }
        byte[] buffer = new byte[maximumBytes + 1];
        int length = 0,
            read;
        while (
            length < buffer.Length
            && (
                read = await http.Request.Body.ReadAsync(
                    buffer.AsMemory(length),
                    http.RequestAborted
                )
            ) > 0
        )
        {
            length += read;
        }
        if (length > maximumBytes)
        {
            throw new BadHttpRequestException("Input too large.");
        }
        CheckText(buffer.AsSpan(0, length));
        using var document = JsonDocument.Parse(buffer.AsMemory(0, length));
        return document.RootElement.ValueKind == JsonValueKind.Object
            ? document.RootElement.Clone()
            : throw new BadHttpRequestException("JSON object required.");
    }

    public static string Text(JsonElement body, string name) =>
        body.TryGetProperty(name, out JsonElement value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()!
            : throw new BadHttpRequestException("Invalid " + name + ".");

    // An escape that is half a character parses, and throws
    // InvalidOperationException only when a name or value is read: that is
    // invalid input too.
    private static void CheckText(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json);
        try
        {
            while (reader.Read())
            {
                if (
                    reader.TokenType
                    is JsonTokenType.String
                        or JsonTokenType.PropertyName
                )
                {
                    _ = reader.GetString();
                }
            }
        }
        catch (InvalidOperationException)
        {
            throw new BadHttpRequestException("Invalid text.");
        }
    }
}
