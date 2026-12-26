using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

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

    /// <summary>
    /// Sends a mail whose base64 MIME exceeds MaximumRequestBytes as a draft
    /// with uploaded files, then sends the draft. Off by default; needs the
    /// Mail.ReadWrite permission as well as Mail.Send, and MaximumRequestBytes
    /// of 4,000,000. The draft shows in the mailbox's Drafts folder while the
    /// files upload. For a connection, an answer of
    /// IMailAccessTokenSource.AllowsLargeMessagesAsync comes first.
    /// </summary>
    public bool LargeMessages { get; set; }

    /// <summary>
    /// A multiple of 327,680 bytes, at most 3,932,160: the size of one range
    /// of an upload session.
    /// </summary>
    public int UploadChunkBytes { get; set; } = 3_932_160;

    public bool IsValid() =>
        ServiceRoot is { IsAbsoluteUri: true }
        && ServiceRoot.UserInfo.Length == 0
        && ServiceRoot.Query.Length == 0
        && ServiceRoot.Fragment.Length == 0
        && ServiceRoot.AbsolutePath == "/v1.0/"
        && TimeoutMilliseconds is >= 1000 and <= 60000
        && MaximumMimeBytes > 0
        && MaximumRequestBytes is > 0 and <= 4_000_000
        && UploadChunkBytes is > 0 and <= 3_932_160
        && UploadChunkBytes % 327_680 == 0
        && (!LargeMessages || MaximumRequestBytes >= 4_000_000)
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
    private readonly GraphLargeMessages _large;
    private readonly bool _largeByDefault;
    private readonly MailAttachmentPolicy _policy;
    private readonly IMailAttachmentSource? _attachmentSource;

    public MailProvider Provider => MailProvider.MicrosoftGraph;

    public GraphMailTransport(
        IOptions<GraphMailOptions> options,
        IMailConnectionAuthority authority,
        IMailAccessTokenSource tokens,
        TimeProvider clock,
        MailAttachmentPolicy? attachmentPolicy = null,
        IMailAttachmentSource? attachmentSource = null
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
        _policy = attachmentPolicy ?? MailAttachmentPolicy.Default;
        _attachmentSource = attachmentSource;
        _maximumMimeBytes = settings.MaximumMimeBytes;
        _maximumRequestBytes = settings.MaximumRequestBytes;
        _large = new(settings.UploadChunkBytes);
        _largeByDefault = settings.LargeMessages;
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
        MailAccessToken? used = null;
        try
        {
            return await SubmitCoreAsync(
                connection,
                message,
                token => used = token,
                cancellationToken
            );
        }
        catch (MailSubmissionException error)
        {
            if (
                error.Failure == MailFailure.AuthenticationRequired
                && used is not null
                && _tokens is IRefusedTokenSource source
            )
            {
                source.Invalidate(used);
            }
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
        Action<MailAccessToken> obtained,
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
            _policy,
            _attachmentSource,
            connection.DatabaseIndex,
            token => AllowLargeAsync(connection, token),
            _clock,
            async token =>
            {
                MailAccessToken access = await _tokens.GetAsync(
                    connection,
                    MailTokenAudience.MicrosoftGraph,
                    token
                );
                obtained(access);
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

    // Asked before any token or request: whatever goes wrong, nothing was sent.
    private async Task<GraphLargeMessages?> AllowLargeAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        try
        {
            bool? allowed = await _tokens.AllowsLargeMessagesAsync(
                connection,
                cancellationToken
            );
            return allowed ?? _largeByDefault ? _large : null;
        }
        catch (Exception error)
            when (error
                    is not MailSubmissionException
                        or MailSubmissionException
                        {
                            Failure: MailFailure.UnknownOutcome
                        }
            )
        {
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = GraphSendMail.TimedOut(error),
            };
        }
    }
}

public static class GraphMailRegistration
{
    public static IServiceCollection AddTasselliGraphMail(
        this IServiceCollection services,
        Action<GraphMailOptions>? configure = null
    )
    {
        services.AddTasselliConnectedMail();
        services
            .AddOptions<GraphMailOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid Microsoft Graph mail configuration."
            )
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<MailAttachmentOptions>,
                GraphAttachmentLimit
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<GraphMailOptions>,
                GraphMailboxRequestLimit
            >()
        );
        services.AddScoped<IMailConnectionTransport, GraphMailTransport>();
        return services;
    }
}

// A mailbox connected by consent may send large messages with the option off,
// so its request ceiling has the same minimum as with the option on.
internal sealed class GraphMailboxRequestLimit(
    IEnumerable<MailboxTokensEnabled> enabled
) : IValidateOptions<GraphMailOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        GraphMailOptions options
    ) =>
        enabled.Any() && options.MaximumRequestBytes < 4_000_000
            ? ValidateOptionsResult.Fail(
                "Mailboxes connected by consent need a Graph MaximumRequestBytes of 4,000,000."
            )
            : ValidateOptionsResult.Success;
}

internal sealed class GraphAttachmentLimit(
    IOptions<GraphMailOptions> graph,
    IEnumerable<MailAttachmentsEnabled> enabled
) : IValidateOptions<MailAttachmentOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        MailAttachmentOptions options
    ) =>
        enabled.Any()
        && MailAttachmentPolicy.EncodedSize(options.MaximumTotalBytes)
            > graph.Value.MaximumMimeBytes
            ? ValidateOptionsResult.Fail(
                "MaximumTotalBytes does not fit the Graph MaximumMimeBytes."
            )
            : ValidateOptionsResult.Success;
}
