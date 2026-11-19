using System.Net;
using Fabricators.Application.Mailing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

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
        _http = new HttpClient(GraphSendMail.Handler, disposeHandler: false)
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
        try
        {
            return await SubmitCoreAsync(
                connection,
                message,
                cancellationToken
            );
        }
        catch (MailSubmissionException error)
        {
            throw error.WithTransport(MailTransportNames.Graph);
        }
    }

    public void Dispose()
    {
        _http.Dispose();
    }

    private async Task<MailSubmission> SubmitCoreAsync(
        MailConnection connection,
        OutgoingMail message,
        CancellationToken cancellationToken
    )
    {
        MailMessageComposer.RequireConnection(connection, Provider, message);
        if (
            connection.Authentication
                is not (
                    MailAuthentication.DelegatedOAuth
                    or MailAuthentication.ApplicationOAuth
                )
            || !GraphSendMail.IsMailboxId(connection.MailboxId)
        )
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        return await GraphSendMail.SubmitAsync(
            _http,
            _root,
            connection.MailboxId,
            message,
            new MailSizeLimit(_maximumMimeBytes).Restrict(
                connection.MaximumMimeBytes,
                MailSizeLimitKind.ConnectionMime
            ),
            _maximumRequestBytes,
            _clock,
            async token =>
            {
                MailAccessToken access = await _tokens.GetAsync(
                    connection,
                    MailTokenAudience.MicrosoftGraph,
                    token
                );
                MailMessageComposer.RequireToken(
                    access,
                    connection,
                    MailTokenAudience.MicrosoftGraph,
                    _clock.GetUtcNow()
                );
                return access.Reveal();
            },
            token =>
                _authority.EnsureCurrentAsync(
                    connection,
                    MailCapability.Send,
                    token
                ),
            cancellationToken
        );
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
