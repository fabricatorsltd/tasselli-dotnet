using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

/// <summary>
/// Sends the GET requests of the providers, only to the host of the provider
/// the token is for, and reads their JSON within its limits.
/// </summary>
internal sealed class CalendarHttp : IDisposable
{
    public const int MaximumJsonBytes = 8 * 1024 * 1024;

    private const int MaximumErrorBytes = 16 * 1024;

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
    /// <param name="forbidden">What a reason in the body of a 403 means, if it says more than the status.</param>
    /// <param name="cancellationToken">Ends the request and the reading.</param>
    public async Task<JsonDocument> GetAsync(
        Uri address,
        CalendarAccessToken token,
        string? prefer,
        Func<string, CalendarFailure?>? forbidden,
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
        using var request = new HttpRequestMessage(HttpMethod.Get, address);
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            token.Reveal()
        );
        if (prefer is not null)
        {
            request.Headers.Add("Prefer", prefer);
        }
        using HttpResponseMessage response = await _http.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken
        );
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw await FailureAsync(response, forbidden, cancellationToken);
        }
        byte[] body = await ReadAsync(
            response.Content,
            MaximumJsonBytes,
            cancellationToken
        ) ?? throw new CalendarException(CalendarFailure.Rejected);
        return Parse(body)
            ?? throw new CalendarException(CalendarFailure.Rejected);
    }

    public void Dispose() => _http.Dispose();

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
        Func<string, CalendarFailure?>? forbidden,
        CancellationToken cancellationToken
    )
    {
        int status = (int)response.StatusCode;
        CalendarFailure failure = status switch
        {
            401 => CalendarFailure.AuthenticationRequired,
            403 => CalendarFailure.AccessDenied,
            404 => CalendarFailure.CalendarNotFound,
            429 => CalendarFailure.Throttled,
            408 or >= 500 => CalendarFailure.Unavailable,
            _ => CalendarFailure.Rejected,
        };
        if (status == 403 && forbidden is not null)
        {
            failure = await ReasonAsync(response, forbidden, cancellationToken)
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
                    || !error.TryGetProperty("errors", out JsonElement errors)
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
