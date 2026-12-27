using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.Google;

/// <summary>
/// Sends from the Gmail mailbox of a connection with the token of the person
/// who gave consent. The scope gmail.send is enough.
/// </summary>
public sealed class ConnectedGmailTransport
    : IMailConnectionTransport,
        IDisposable
{
    private readonly IMailConnectionAuthority _authority;
    private readonly IMailAccessTokenSource _tokens;
    private readonly TimeProvider _clock;
    private readonly Uri _root;
    private readonly HttpClient _http;
    private readonly long _maximumMimeBytes;
    private readonly MailAttachmentPolicy _policy;
    private readonly IMailAttachmentSource? _attachmentSource;

    public MailProvider Provider => MailProvider.Gmail;

    public ConnectedGmailTransport(
        IOptions<GmailOptions> options,
        IMailConnectionAuthority authority,
        IMailAccessTokenSource tokens,
        TimeProvider clock,
        MailAttachmentPolicy? attachmentPolicy = null,
        IMailAttachmentSource? attachmentSource = null
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        GmailOptions settings = options.Value;
        if (!settings.IsValid())
        {
            throw new OptionsValidationException(
                nameof(GmailOptions),
                typeof(GmailOptions),
                ["Invalid Gmail configuration."]
            );
        }
        _root = settings.ServiceRoot;
        _authority = authority;
        _tokens = tokens;
        _clock = clock;
        _policy = attachmentPolicy ?? MailAttachmentPolicy.Default;
        _attachmentSource = attachmentSource;
        _maximumMimeBytes = settings.MaximumMimeBytes;
        _http = new HttpClient(GmailSend.Handler, disposeHandler: false)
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
            throw error.WithTransport(MailTransportNames.Gmail);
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
        MailRefusal.Run(message, () =>
            MailMessageComposer.RequireConnection(connection, Provider, message)
        );
        if (
            connection.Authentication != MailAuthentication.DelegatedOAuth
            || !GmailSend.IsMailbox(connection.MailboxId)
        )
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        return await GmailSend.SubmitAsync(
            _http,
            _root,
            connection.MailboxId,
            message,
            new MailSizeLimit(_maximumMimeBytes)
                .Restrict(
                    connection.MaximumMimeBytes,
                    MailSizeLimitKind.ConnectionMime
                )
                .Restrict(
                    GmailOptions.MaximumUploadBytes,
                    MailSizeLimitKind.ProviderMime
                ),
            _policy,
            _attachmentSource,
            connection.DatabaseIndex,
            _clock,
            async token =>
            {
                await EnsureCurrentAsync(connection, token);
                MailAccessToken access = await MailHostCall.RunAsync(
                    () =>
                        _tokens.GetAsync(
                            connection,
                            MailTokenAudience.Gmail,
                            token
                        ),
                    token
                );
                obtained(access);
                MailMessageComposer.RequireToken(
                    access,
                    connection,
                    MailTokenAudience.Gmail,
                    _clock.GetUtcNow()
                );
                return access.Reveal();
            },
            token => EnsureCurrentAsync(connection, token),
            cancellationToken
        );
    }

    private Task EnsureCurrentAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    ) =>
        MailHostCall.RunAsync(
            () =>
                _authority.EnsureCurrentAsync(
                    connection,
                    MailCapability.Send,
                    cancellationToken
                ),
            cancellationToken
        );
}

public static class ConnectedGmailRegistration
{
    /// <summary>
    /// Adds sending through the Gmail API for connections of
    /// MailProvider.Gmail with MailAuthentication.DelegatedOAuth. The host
    /// supplies IMailConnectionAuthority and an IMailAccessTokenSource that
    /// answers for MailTokenAudience.Gmail.
    /// </summary>
    public static IServiceCollection AddTasselliConnectedGmail(
        this IServiceCollection services,
        Action<GmailOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddTasselliConnectedMail();
        services
            .AddOptions<GmailOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid Gmail configuration."
            )
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<MailAttachmentOptions>,
                ConnectedGmailAttachmentLimit
            >()
        );
        services.AddScoped<IMailConnectionTransport, ConnectedGmailTransport>();
        return services;
    }
}

internal sealed class ConnectedGmailAttachmentLimit(
    IOptions<GmailOptions> gmail,
    IEnumerable<MailAttachmentsEnabled> enabled
) : IValidateOptions<MailAttachmentOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        MailAttachmentOptions options
    ) =>
        enabled.Any()
        && MailAttachmentPolicy.EncodedSize(options.MaximumTotalBytes)
            > gmail.Value.MaximumMimeBytes
            ? ValidateOptionsResult.Fail(
                "MaximumTotalBytes does not fit the Gmail MaximumMimeBytes."
            )
            : ValidateOptionsResult.Success;
}
