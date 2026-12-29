using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

/// <summary>
/// Sends the requests of the providers, only to the host of the provider the
/// token is for, and reads their JSON within its limits. What is sent and what
/// comes back is in no exception.
/// </summary>
internal sealed class CalendarHttp : IDisposable
{
    public const int MaximumJsonBytes = 8 * 1024 * 1024;

    private const int MaximumErrorBytes = 16 * 1024;

    private const string Json = "application/json";

    // Deeper than any answer of the fields that are asked for.
    private const int MaximumDepth = 32;

    private readonly HttpClient _http;
    private readonly TimeProvider _clock;

    /// <summary>
    /// No redirect takes the token elsewhere. Without a propagator there is no
    /// activity of the request, whose address names a calendar.
    /// </summary>
    internal static SocketsHttpHandler Handler { get; } =
        new()
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ActivityHeadersPropagator = null,
        };

    public CalendarHttp(TimeProvider clock)
        : this(Handler, clock) { }

    internal CalendarHttp(HttpMessageHandler handler, TimeProvider clock)
    {
        _clock = clock;
        // The reader owns the time limit.
        _http = new HttpClient(handler, disposeHandler: false)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
    }

    /// <summary>The object of a successful answer; anything else throws.</summary>
    /// <param name="address">Where to read.</param>
    /// <param name="token">The token of the call.</param>
    /// <param name="prefer">The Prefer header, if any.</param>
    /// <param name="meaning">What the status and a reason in the body mean, if they say more than the status alone.</param>
    /// <param name="cancellationToken">Ends the request and the reading.</param>
    public async Task<JsonDocument> GetAsync(
        Uri address,
        CalendarAccessToken token,
        string? prefer,
        Func<int, string, CalendarFailure?>? meaning,
        CancellationToken cancellationToken
    )
    {
        using HttpResponseMessage response = await SendAsync(
            HttpMethod.Get,
            address,
            token,
            prefer,
            null,
            meaning,
            cancellationToken
        );
        return await ObjectAsync(response, cancellationToken);
    }

    /// <summary>
    /// Sends a change once and returns the object of the answer. A failure
    /// without a status, and one of 408 or 500 and above, leaves open whether
    /// the change was made.
    /// </summary>
    public async Task<JsonDocument> ChangeAsync(
        HttpMethod method,
        Uri address,
        CalendarAccessToken token,
        string? prefer,
        JsonObject body,
        Func<int, string, CalendarFailure?>? meaning,
        CancellationToken cancellationToken
    )
    {
        using HttpResponseMessage response = await SendAsync(
            method,
            address,
            token,
            prefer,
            body,
            meaning,
            cancellationToken
        );
        return await ObjectAsync(response, cancellationToken);
    }

    /// <summary>As ChangeAsync, for a change whose answer nobody needs.</summary>
    public async Task ApplyAsync(
        HttpMethod method,
        Uri address,
        CalendarAccessToken token,
        string? prefer,
        JsonObject? body,
        Func<int, string, CalendarFailure?>? meaning,
        CancellationToken cancellationToken
    )
    {
        using HttpResponseMessage response = await SendAsync(
            method,
            address,
            token,
            prefer,
            body,
            meaning,
            cancellationToken
        );
    }

    public void Dispose() => _http.Dispose();

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        Uri address,
        CalendarAccessToken token,
        string? prefer,
        JsonObject? body,
        Func<int, string, CalendarFailure?>? meaning,
        CancellationToken cancellationToken
    )
    {
        string host = token.Provider switch
        {
            CalendarProvider.MicrosoftGraph => "graph.microsoft.com",
            CalendarProvider.Google => "www.googleapis.com",
            _ => throw new CalendarException(
                CalendarFailure.InvalidConfiguration
            ),
        };
        if (
            address.Scheme != Uri.UriSchemeHttps
            || address.Host != host
            || !address.IsDefaultPort
            || address.UserInfo.Length > 0
        )
        {
            throw new CalendarException(CalendarFailure.InvalidConfiguration);
        }
        using var request = new HttpRequestMessage(method, address);
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            token.Reveal()
        );
        if (prefer is not null)
        {
            request.Headers.Add("Prefer", prefer);
        }
        if (body is not null)
        {
            request.Content = new StringContent(
                body.ToJsonString(),
                Encoding.UTF8,
                Json
            );
        }
        HttpResponseMessage response = await _http.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken
        );
        bool reads = method == HttpMethod.Get;
        if (
            response.StatusCode == HttpStatusCode.OK
            || !reads
                && response.StatusCode
                    is HttpStatusCode.Created
                        or HttpStatusCode.NoContent
        )
        {
            return response;
        }
        using (response)
        {
            throw await FailureAsync(
                response,
                reads,
                meaning,
                cancellationToken
            );
        }
    }

    private static async Task<JsonDocument> ObjectAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        byte[] body = await ReadAsync(
            response.Content,
            MaximumJsonBytes,
            cancellationToken
        ) ?? throw new CalendarException(CalendarFailure.Rejected);
        return Parse(body)
            ?? throw new CalendarException(CalendarFailure.Rejected);
    }

    private static JsonDocument? Parse(byte[] body)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(
                body,
                new JsonDocumentOptions { MaxDepth = MaximumDepth }
            );
        }
        catch (JsonException)
        {
            return null;
        }
        if (document.RootElement.ValueKind == JsonValueKind.Object)
        {
            return document;
        }
        document.Dispose();
        return null;
    }

    // Counted as the bytes arrive: a declared length proves nothing.
    private static async Task<byte[]?> ReadAsync(
        HttpContent content,
        int maximum,
        CancellationToken cancellationToken
    )
    {
        await using Stream body = await content.ReadAsStreamAsync(
            cancellationToken
        );
        using var answer = new MemoryStream();
        byte[] chunk = new byte[81920];
        int read;
        while ((read = await body.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (answer.Length + read > maximum)
            {
                return null;
            }
            await answer.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
        }
        return answer.ToArray();
    }

    private async Task<CalendarException> FailureAsync(
        HttpResponseMessage response,
        bool reads,
        Func<int, string, CalendarFailure?>? meaning,
        CancellationToken cancellationToken
    )
    {
        int status = (int)response.StatusCode;
        CalendarFailure failure = status switch
        {
            401 => CalendarFailure.AuthenticationRequired,
            403 => CalendarFailure.AccessDenied,
            404 => CalendarFailure.CalendarNotFound,
            409 or 412 when !reads => CalendarFailure.Conflict,
            429 => CalendarFailure.Throttled,
            408 or >= 500 => CalendarFailure.Unavailable,
            _ => CalendarFailure.Rejected,
        };
        // A read has nothing to tell apart but these two.
        if (
            meaning is not null
            && (status is 403 or 404 || !reads && status is >= 400 and < 500)
        )
        {
            // An answer without a reason has a meaning too.
            failure = await ReasonAsync(
                response,
                reason => meaning(status, reason),
                cancellationToken
            )
                ?? meaning(status, string.Empty)
                ?? failure;
        }
        return new(
            failure,
            failure == CalendarFailure.Throttled ? RetryAfter(response) : null,
            status
        );
    }

    private static async Task<CalendarFailure?> ReasonAsync(
        HttpResponseMessage response,
        Func<string, CalendarFailure?> meaning,
        CancellationToken cancellationToken
    )
    {
        try
        {
            if (
                await ReadAsync(
                    response.Content,
                    MaximumErrorBytes,
                    cancellationToken
                )
                    is not { } body
                || Parse(body) is not { } parsed
            )
            {
                return null;
            }
            using (parsed)
            {
                if (
                    !parsed.RootElement.TryGetProperty(
                        "error",
                        out JsonElement error
                    )
                    || error.ValueKind != JsonValueKind.Object
                )
                {
                    return null;
                }
                // Graph has one code, a text; the code of Google is the status.
                if (
                    error.TryGetProperty("code", out JsonElement code)
                    && code.ValueKind == JsonValueKind.String
                )
                {
                    return meaning(code.GetString()!);
                }
                if (
                    !error.TryGetProperty("errors", out JsonElement errors)
                    || errors.ValueKind != JsonValueKind.Array
                )
                {
                    return null;
                }
                foreach (JsonElement entry in errors.EnumerateArray())
                {
                    if (
                        entry.ValueKind == JsonValueKind.Object
                        && entry.TryGetProperty(
                            "reason",
                            out JsonElement reason
                        )
                        && reason.ValueKind == JsonValueKind.String
                        && meaning(reason.GetString()!) is { } found
                    )
                    {
                        return found;
                    }
                }
                return null;
            }
        }
        catch (Exception error)
            when (error
                    is HttpRequestException
                        or IOException
                        or InvalidOperationException
            )
        {
            return null;
        }
    }

    private TimeSpan? RetryAfter(HttpResponseMessage response)
    {
        RetryConditionHeaderValue? retry = response.Headers.RetryAfter;
        TimeSpan? after = retry?.Delta
            ?? (retry?.Date is { } date ? date - _clock.GetUtcNow() : null);
        return after is { } duration
            ? TimeSpan.FromSeconds(Math.Clamp(duration.TotalSeconds, 0, 86400))
            : null;
    }
}
