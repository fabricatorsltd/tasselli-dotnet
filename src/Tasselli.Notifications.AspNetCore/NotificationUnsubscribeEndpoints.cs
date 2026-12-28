using System.Diagnostics.Metrics;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using Tasselli.Application.Notifications;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Notifications.AspNetCore;

/// <summary>
/// The one-click unsubscribe route (RFC 8058). Mailbox providers post a form
/// without cookies or the app's Origin, so the route is anonymous, has no
/// antiforgery check and is reached outside SvelteKit, through the kit's
/// forwarder or a proxy. The path holds the token: Tasselli never logs it,
/// and the host must redact it in proxy and hosting logs.
/// </summary>
public static partial class NotificationUnsubscribeEndpoints
{
    /// <summary>The route the kit's forwarders call by default.</summary>
    public const string DefaultPattern = "/notifications/unsubscribe/{token}";

    /// <summary>The largest POST body read, multipart boundaries and headers included.</summary>
    public const int MaximumBodyBytes = 8192;

    private const string TokenSegment = "/{token}";
    private const string Field = "List-Unsubscribe";
    private const string OneClick = "One-Click";

    private static readonly Meter Meter = new("Tasselli.Notifications");

    // A POST refused before its token is read: wrong type, size or field.
    private static readonly Counter<long> RefusedBodies =
        Meter.CreateCounter<long>(
            "tasselli.notifications.unsubscribe.refused_bodies"
        );

    /// <summary>
    /// Maps POST and GET on pattern, which ends with "/{token}". POST takes
    /// application/x-www-form-urlencoded or multipart/form-data of at most 8
    /// KiB with one field List-Unsubscribe equal to One-Click, applies the
    /// token and answers 200 with an empty body whatever the outcome. GET
    /// changes nothing: 303 to NotificationOptions.PreferencesUrl when set,
    /// else 404. Every answer carries Cache-Control: no-store,
    /// Referrer-Policy: no-referrer and X-Robots-Tag: noindex. The route is
    /// anonymous and requires the named rate limiting policy; a blank policy
    /// or a malformed pattern throws ArgumentException, and missing
    /// AddTasselliNotifications or UnsubscribeKeys throws
    /// InvalidOperationException.
    /// </summary>
    public static RouteGroupBuilder MapTasselliNotificationUnsubscribe(
        this IEndpointRouteBuilder endpoints,
        string pattern,
        string rateLimitPolicy
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(pattern);
        ArgumentException.ThrowIfNullOrWhiteSpace(rateLimitPolicy);
        if (
            !pattern.StartsWith('/')
            || !pattern.EndsWith(TokenSegment, StringComparison.Ordinal)
            || pattern.Length == TokenSegment.Length
            || pattern.Count(character => character is '{' or '}') != 2
        )
        {
            throw new ArgumentException(
                "The pattern must be a path that ends with /{token}.",
                nameof(pattern)
            );
        }
        IServiceProviderIsService services =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (!services.IsService(typeof(INotificationUnsubscriber)))
        {
            throw new InvalidOperationException(
                "MapTasselliNotificationUnsubscribe requires AddTasselliNotifications."
            );
        }
        if (
            endpoints
                .ServiceProvider.GetRequiredService<
                    IOptions<NotificationOptions>
                >()
                .Value.UnsubscribeKeys.Count == 0
        )
        {
            throw new InvalidOperationException(
                "MapTasselliNotificationUnsubscribe requires NotificationOptions.UnsubscribeKeys."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(
            pattern[..^TokenSegment.Length]
        );
        group.AllowAnonymous();
        group.DisableAntiforgery();
        group.RequireDeclaredRateLimit(rateLimitPolicy);
        group.MapPost(TokenSegment, PostAsync);
        group.MapGet(
            TokenSegment,
            (HttpContext http, IOptions<NotificationOptions> options) =>
            {
                Quiet(http);
                if (options.Value.PreferencesUrl is not { } url)
                {
                    return Results.NotFound();
                }
                http.Response.Headers.Location = url;
                return Results.StatusCode(StatusCodes.Status303SeeOther);
            }
        );
        return group;
    }

    private static async Task<IResult> PostAsync(
        HttpContext http,
        string token,
        INotificationUnsubscriber unsubscriber,
        ILoggerFactory loggers
    )
    {
        Quiet(http);
        try
        {
            if (await OneClickAsync(http.Request, http.RequestAborted))
            {
                await unsubscriber.UnsubscribeAsync(token, http.RequestAborted);
            }
            else
            {
                RefusedBodies.Add(1);
            }
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !http.RequestAborted.IsCancellationRequested
            )
        {
            // Never the path or the token: only the error type.
            UnsubscribeFailed(
                loggers.CreateLogger(typeof(NotificationUnsubscribeEndpoints)),
                error.GetType().Name
            );
        }
        return Results.Ok();
    }

    // The headers of every answer: the path holds a token, so no cache
    // keeps it, no Referer carries it and no index lists it.
    private static void Quiet(HttpContext http)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        http.Response.Headers["X-Robots-Tag"] = "noindex";
    }

    // True for a form body of at most MaximumBodyBytes whose only
    // List-Unsubscribe field is One-Click (RFC 8058 section 3.2).
    private static async Task<bool> OneClickAsync(
        HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        if (
            !MediaTypeHeaderValue.TryParse(
                request.ContentType,
                out MediaTypeHeaderValue? media
            )
        )
        {
            return false;
        }
        bool form = media.MediaType.Equals(
            "application/x-www-form-urlencoded",
            StringComparison.OrdinalIgnoreCase
        );
        if (
            !form
            && !media.MediaType.Equals(
                "multipart/form-data",
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            return false;
        }
        byte[] buffer = new byte[MaximumBodyBytes + 1];
        int length = 0,
            read;
        while (
            length < buffer.Length
            && (
                read = await request.Body.ReadAsync(
                    buffer.AsMemory(length),
                    cancellationToken
                )
            ) > 0
        )
        {
            length += read;
        }
        if (length > MaximumBodyBytes)
        {
            return false;
        }
        List<string> values = [];
        if (form)
        {
            string text;
            try
            {
                text = new UTF8Encoding(false, true).GetString(
                    buffer,
                    0,
                    length
                );
            }
            catch (DecoderFallbackException)
            {
                return false;
            }
            foreach (
                QueryStringEnumerable.EncodedNameValuePair pair in new QueryStringEnumerable(
                    text
                )
            )
            {
                if (pair.DecodeName().Span.SequenceEqual(Field))
                {
                    values.Add(pair.DecodeValue().ToString());
                }
            }
        }
        else if (!await MultipartAsync(media, buffer, length, values))
        {
            return false;
        }
        return values is [OneClick];
    }

    private static async Task<bool> MultipartAsync(
        MediaTypeHeaderValue media,
        byte[] buffer,
        int length,
        List<string> values
    )
    {
        string boundary = HeaderUtilities.RemoveQuotes(media.Boundary).Value
            ?? "";
        if (boundary.Length is 0 or > 70)
        {
            return false;
        }
        try
        {
            using var body = new MemoryStream(buffer, 0, length, false);
            var reader = new MultipartReader(boundary, body)
            {
                HeadersLengthLimit = MaximumBodyBytes,
                BodyLengthLimit = MaximumBodyBytes,
            };
            while (await reader.ReadNextSectionAsync() is { } section)
            {
                if (
                    !ContentDispositionHeaderValue.TryParse(
                        section.ContentDisposition,
                        out ContentDispositionHeaderValue? disposition
                    )
                    || !disposition.IsFormDisposition()
                    || HeaderUtilities.RemoveQuotes(disposition.Name).Value
                        != Field
                )
                {
                    continue;
                }
                using var text = new StreamReader(
                    section.Body,
                    new UTF8Encoding(false, true)
                );
                values.Add(await text.ReadToEndAsync());
            }
            return true;
        }
        catch (Exception error)
            when (error
                    is IOException
                        or InvalidDataException
                        or DecoderFallbackException
            )
        {
            return false;
        }
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Error,
        Message = "A one-click unsubscribe failed with {ErrorType}; it answered 200."
    )]
    private static partial void UnsubscribeFailed(
        ILogger logger,
        string errorType
    );
}
