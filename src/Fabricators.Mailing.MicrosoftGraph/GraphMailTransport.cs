using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Fabricators.Application.Mailing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Mailing.MicrosoftGraph;

public sealed class GraphMailOptions
{
    public Uri ServiceRoot { get; set; } =
        new("https://graph.microsoft.com/v1.0/");
    public bool AllowUnencryptedLoopback { get; set; }
    public int TimeoutMilliseconds { get; set; } = 10000;
    public long MaximumMimeBytes { get; set; } =
        MailSizeLimit.DefaultMaximumMimeBytes;

    /// <summary>May lower the conservative 4 MB write-request ceiling.</summary>
    public long MaximumRequestBytes { get; set; } = 4_000_000;

    public bool IsValid() =>
        ServiceRoot is { IsAbsoluteUri: true }
        && ServiceRoot.UserInfo.Length == 0
        && ServiceRoot.Query.Length == 0
        && ServiceRoot.Fragment.Length == 0
        && ServiceRoot.AbsolutePath == "/v1.0/"
        && TimeoutMilliseconds is >= 1000 and <= 60000
        && MaximumMimeBytes > 0
        && MaximumRequestBytes is > 0 and <= 4_000_000
        && (
            ServiceRoot.Scheme == "https"
                && ServiceRoot.Host == "graph.microsoft.com"
                && ServiceRoot.IsDefaultPort
            || AllowUnencryptedLoopback
                && ServiceRoot.Scheme == "http"
                && IPAddress.TryParse(ServiceRoot.Host, out IPAddress? address)
                && IPAddress.IsLoopback(address)
        );
}

public sealed class GraphMailTransport : IMailConnectionTransport, IDisposable
{
    private static readonly SocketsHttpHandler SharedHandler = new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    };
    private readonly IMailConnectionAuthority _authority;
    private readonly IMailAccessTokenSource _tokens;
    private readonly TimeProvider _clock;
    private readonly Uri _root;
    private readonly HttpClient _http;
    private readonly long _maximumMimeBytes;
    private readonly long _maximumRequestBytes;

    public MailProvider Provider => MailProvider.MicrosoftGraph;

    public GraphMailTransport(
        IOptions<GraphMailOptions> options,
        IMailConnectionAuthority authority,
        IMailAccessTokenSource tokens,
        TimeProvider clock
    )
    {
        GraphMailOptions settings = options.Value;
        if (!settings.IsValid())
        {
            throw new OptionsValidationException(
                nameof(GraphMailOptions),
                typeof(GraphMailOptions),
                ["Invalid Microsoft Graph mail configuration."]
            );
        }
        _root = settings.ServiceRoot;
        _authority = authority;
        _tokens = tokens;
        _clock = clock;
        _maximumMimeBytes = settings.MaximumMimeBytes;
        _maximumRequestBytes = settings.MaximumRequestBytes;
        _http = new HttpClient(SharedHandler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromMilliseconds(settings.TimeoutMilliseconds),
        };
    }

    public async Task<MailSubmission> SubmitAsync(
        MailConnection connection,
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        MailMessageComposer.RequireConnection(connection, Provider, message);
        if (
            connection.Authentication
                is not (
                    MailAuthentication.DelegatedOAuth
                    or MailAuthentication.ApplicationOAuth
                )
            || string.IsNullOrWhiteSpace(connection.MailboxId)
            || connection.MailboxId.Length > 320
            || connection.MailboxId is "." or ".."
            || connection.MailboxId.Any(character =>
                !char.IsAsciiLetterOrDigit(character)
                && character is not ('@' or '.' or '-' or '_' or '+')
            )
        )
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        using MimeMessage mime = MailMessageComposer.Create(message);
        FormatOptions format = FormatOptions.Default.Clone();
        format.NewLineFormat = NewLineFormat.Dos;
        format.HiddenHeaders.Remove(HeaderId.Bcc);
        MailSizeLimit limit = new MailSizeLimit(_maximumMimeBytes).Restrict(
            connection.MaximumMimeBytes,
            MailSizeLimitKind.ConnectionMime
        );
        long mimeBytes = await MailMimeSize.MeasureAsync(
            mime,
            format,
            limit,
            cancellationToken
        );
        long requestBytes = checked(4 * ((mimeBytes + 2) / 3));
        MailMimeSize.RequireFits(
            requestBytes,
            new(_maximumRequestBytes, MailSizeLimitKind.ProviderRequest)
        );
        MailAccessToken access = await _tokens.GetAsync(
            connection,
            MailTokenAudience.MicrosoftGraph,
            cancellationToken
        );
        MailMessageComposer.RequireToken(
            access,
            connection,
            MailTokenAudience.MicrosoftGraph,
            _clock.GetUtcNow()
        );
        using var wire = new MemoryStream();
        await mime.WriteToAsync(format, wire, cancellationToken);
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(
                _root,
                "users/"
                    + Uri.EscapeDataString(connection.MailboxId)
                    + "/sendMail"
            )
        );
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            access.Reveal()
        );
        request.Content = new StringContent(
            Convert.ToBase64String(wire.ToArray()),
            Encoding.ASCII,
            "text/plain"
        );
        await _authority.EnsureCurrentAsync(
            connection,
            MailCapability.Send,
            cancellationToken
        );
        cancellationToken.ThrowIfCancellationRequested();
        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken
            );
        }
        catch (Exception error)
            when (error is HttpRequestException or OperationCanceledException)
        {
            throw new MailSubmissionException(MailFailure.UnknownOutcome);
        }
        using (response)
        {
            if (response.StatusCode != HttpStatusCode.Accepted)
            {
                throw Failure(response);
            }
            Guid? requestId =
                response.Headers.TryGetValues(
                    "request-id",
                    out IEnumerable<string>? values
                ) && Guid.TryParse(values.FirstOrDefault(), out Guid parsed)
                    ? parsed
                    : null;
            return new MailSubmission(message.MessageId, _clock.GetUtcNow())
            {
                ProviderRequestId = requestId,
            };
        }
    }

    public void Dispose()
    {
        _http.Dispose();
    }

    private MailSubmissionException Failure(HttpResponseMessage response)
    {
        int status = (int)response.StatusCode;
        MailFailure failure = status switch
        {
            401 => MailFailure.AuthenticationRequired,
            403 => MailFailure.AccessDenied,
            429 => MailFailure.Throttled,
            413 => MailFailure.MessageTooLarge,
            >= 300 and < 400 => MailFailure.InvalidConfiguration,
            >= 400 and < 500 when status != 408 => MailFailure.Rejected,
            _ => MailFailure.UnknownOutcome,
        };
        RetryConditionHeaderValue? retry = response.Headers.RetryAfter;
        TimeSpan? after = retry?.Delta
            ?? (retry?.Date is { } date ? date - _clock.GetUtcNow() : null);
        if (after is { } duration)
        {
            after = TimeSpan.FromSeconds(
                Math.Clamp(duration.TotalSeconds, 0, 86400)
            );
        }
        return new(failure, after, status);
    }
}

public static class GraphMailRegistration
{
    public static IServiceCollection AddFabricatorsGraphMail(
        this IServiceCollection services,
        Action<GraphMailOptions>? configure = null
    )
    {
        services.AddFabricatorsConnectedMail();
        services
            .AddOptions<GraphMailOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid Microsoft Graph mail configuration."
            )
            .ValidateOnStart();
        services.AddScoped<IMailConnectionTransport, GraphMailTransport>();
        return services;
    }
}
