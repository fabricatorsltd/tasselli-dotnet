using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace Tasselli.Authentication.AspNetCore;

// A recorded response, and the result that sends it again. Only named headers
// are kept: a header of the first request, such as its trace, says nothing
// about the repeat.
internal sealed record IdempotencyResponse(
    int Status,
    Dictionary<string, string?[]> Headers,
    byte[] Body
) : IResult, IStatusCodeHttpResult
{
    internal const string ReplayedHeader = "Idempotency-Replayed";

    // More names or longer values are not a response worth recording.
    private const int MaximumHeaderCharacters = 16 * 1024;

    private static readonly string[] Kept =
    [
        HeaderNames.ContentType,
        HeaderNames.ContentEncoding,
        HeaderNames.ContentLanguage,
        HeaderNames.ContentDisposition,
        HeaderNames.ETag,
        HeaderNames.LastModified,
        HeaderNames.Link,
        HeaderNames.Location,
    ];

    // Secrets, and what belongs to one connection or is computed again.
    private static readonly HashSet<string> Refused = new(
        StringComparer.OrdinalIgnoreCase
    )
    {
        HeaderNames.SetCookie,
        HeaderNames.WWWAuthenticate,
        HeaderNames.ContentLength,
        HeaderNames.TransferEncoding,
        HeaderNames.Connection,
        HeaderNames.Date,
        ReplayedHeader,
    };

    int? IStatusCodeHttpResult.StatusCode => Status;

    public override string ToString() => "[idempotency response]";

    public async Task ExecuteAsync(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        HttpResponse response = httpContext.Response;
        response.StatusCode = Status;
        foreach ((string name, string?[] values) in Headers)
        {
            response.Headers[name] = new StringValues(values);
        }
        response.Headers[ReplayedHeader] = "true";
        if (Body.Length > 0)
        {
            await response.Body.WriteAsync(Body, httpContext.RequestAborted);
        }
    }

    internal static bool IsRefused(string name) => Refused.Contains(name);

    // Takes back what describes a body that is not sent.
    internal static void Clear(HttpResponse response)
    {
        response.ContentLength = null;
        foreach (string name in Kept)
        {
            response.Headers.Remove(name);
        }
    }

    // Null when the headers are too long to record.
    internal static byte[]? Write(
        HttpResponse response,
        IEnumerable<string> more,
        byte[] body
    )
    {
        var headers = new Dictionary<string, string?[]>(
            StringComparer.OrdinalIgnoreCase
        );
        int length = 0;
        foreach (string name in Kept.Concat(more))
        {
            if (
                response.Headers.TryGetValue(name, out StringValues values)
                && headers.TryAdd(name, [.. values])
            )
            {
                length += values.Sum(value => value?.Length ?? 0);
            }
        }
        return length > MaximumHeaderCharacters
            ? null
            : JsonSerializer.SerializeToUtf8Bytes(
                new IdempotencyResponse(response.StatusCode, headers, body)
            );
    }

    internal static IdempotencyResponse? Read(byte[]? recorded) =>
        recorded is null
            ? null
            : JsonSerializer.Deserialize<IdempotencyResponse>(recorded);
}
