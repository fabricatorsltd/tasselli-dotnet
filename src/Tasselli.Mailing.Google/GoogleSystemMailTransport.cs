using System.Collections.Immutable;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.Google;

public sealed class GmailOptions
{
    /// <summary>The documented messages.send media upload maxSize (35 MiB).</summary>
    public const long MaximumUploadBytes = 36_700_160;

    public Uri ServiceRoot { get; set; } = new("https://gmail.googleapis.com/");
    public bool AllowUnencryptedLoopback { get; set; }
    public int TimeoutMilliseconds { get; set; } = 30000;

    /// <summary>The host MIME budget; the Gmail upload limit still applies when this is larger.</summary>
    public long MaximumMimeBytes { get; set; } =
        MailSizeLimit.DefaultMaximumMimeBytes;

    public bool IsValid() =>
        ServiceRoot is { IsAbsoluteUri: true }
        && ServiceRoot.UserInfo.Length == 0
        && ServiceRoot.Query.Length == 0
        && ServiceRoot.Fragment.Length == 0
        && ServiceRoot.AbsolutePath == "/"
        && TimeoutMilliseconds is >= 1000 and <= 120000
        && MaximumMimeBytes > 0
        && (
            ServiceRoot.Scheme == "https"
                && ServiceRoot.Host == "gmail.googleapis.com"
                && ServiceRoot.IsDefaultPort
            || AllowUnencryptedLoopback
                && ServiceRoot.Scheme == "http"
                && IPAddress.TryParse(ServiceRoot.Host, out IPAddress? address)
                && IPAddress.IsLoopback(address)
        );
}

/// <summary>One host-configured Google Workspace mailbox sending through a delegated service account.</summary>
public sealed class GoogleSystemMailOptions
{
    /// <summary>The delegated user's primary address: the assertion sub and the Gmail userId.</summary>
    public string MailboxId { get; set; } = "";

    /// <summary>From addresses, compared ignoring case; any other sender fails before token acquisition or HTTP.</summary>
    public IList<string> AllowedSenders { get; set; } = [];
    public GmailOptions Gmail { get; set; } = new();
    public GoogleServiceAccountOptions ServiceAccount { get; set; } = new();

    public bool IsValid() =>
        GmailSend.IsMailbox(MailboxId)
        && AllowedSenders is { Count: > 0 and <= 50 }
        && AllowedSenders.All(sender =>
            sender is { Length: > 0 and <= 320 }
            && !sender.Any(char.IsControl)
            && MailboxAddress.TryParse(sender, out _)
        )
        && Gmail?.IsValid() == true
        && ServiceAccount?.IsValid() == true;

    public override string ToString() => "[Google system mail options]";
}

public sealed class GoogleSystemMailTransport : IMailTransport, IDisposable
{
    private readonly GoogleServiceAccountTokenSource _tokens;
    private readonly TimeProvider _clock;
    private readonly string _mailboxId;
    private readonly ImmutableArray<string> _allowedSenders;
    private readonly Uri _root;
    private readonly HttpClient _http;
    private readonly long _maximumMimeBytes;
    private readonly MailAttachmentPolicy _policy;
    private readonly IMailAttachmentSource? _attachmentSource;

    public GoogleSystemMailTransport(
        IOptions<GoogleSystemMailOptions> options,
        GoogleServiceAccountTokenSource tokens,
        TimeProvider clock,
        MailAttachmentPolicy? attachmentPolicy = null,
        IMailAttachmentSource? attachmentSource = null
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(tokens);
        GoogleSystemMailOptions settings = options.Value;
        if (
            !settings.IsValid()
            || !string.Equals(
                tokens.DelegatedUser,
                settings.MailboxId,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            throw new OptionsValidationException(
                nameof(GoogleSystemMailOptions),
                typeof(GoogleSystemMailOptions),
                ["Invalid Google system mail configuration."]
            );
        }
        _tokens = tokens;
        _clock = clock;
        _policy = attachmentPolicy ?? MailAttachmentPolicy.Default;
        _attachmentSource = attachmentSource;
        _mailboxId = settings.MailboxId;
        _allowedSenders = [.. settings.AllowedSenders];
        _root = settings.Gmail.ServiceRoot;
        _maximumMimeBytes = settings.Gmail.MaximumMimeBytes;
        _http = new HttpClient(GmailSend.Handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromMilliseconds(
                settings.Gmail.TimeoutMilliseconds
            ),
        };
    }

    public async Task<MailSubmission> SubmitAsync(
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        GoogleServiceAccountToken? used = null;
        try
        {
            MailRefusal.Run(message, () =>
                MailMessageComposer.RequireSender(_allowedSenders, message)
            );
            return await GmailSend.SubmitAsync(
                _http,
                _root,
                _mailboxId,
                message,
                new MailSizeLimit(_maximumMimeBytes).Restrict(
                    GmailOptions.MaximumUploadBytes,
                    MailSizeLimitKind.ProviderMime
                ),
                _policy,
                _attachmentSource,
                null,
                _clock,
                async token =>
                {
                    used = await _tokens.GetAsync(token);
                    return used.Reveal();
                },
                null,
                cancellationToken
            );
        }
        catch (MailSubmissionException error)
        {
            if (
                error.Failure == MailFailure.AuthenticationRequired
                && used is not null
            )
            {
                _tokens.Invalidate(used);
            }
            throw error.WithTransport(MailTransportNames.Gmail);
        }
    }

    public void Dispose()
    {
        _http.Dispose();
    }
}

public static class GoogleSystemMailRegistration
{
    /// <summary>Registers delegated Gmail API sending as the IMailTransport; use instead of AddTasselliMail.</summary>
    public static IServiceCollection AddTasselliGoogleSystemMail(
        this IServiceCollection services,
        Action<GoogleSystemMailOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (
            services.Any(service =>
                service.ServiceType == typeof(IMailTransport)
                && !service.IsKeyedService
            )
        )
        {
            throw new InvalidOperationException(
                "An IMailTransport is already registered. Register one of AddTasselliMail, AddTasselliGraphSystemMail or AddTasselliGoogleSystemMail."
            );
        }
        services
            .AddOptions<GoogleSystemMailOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid Google system mail configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IMailTextDeriver, HtmlMailTextDeriver>();
        services.TryAddSingleton(provider =>
        {
            GoogleSystemMailOptions options = provider
                .GetRequiredService<IOptions<GoogleSystemMailOptions>>()
                .Value;
            return new GoogleServiceAccountTokenSource(
                options.ServiceAccount,
                options.MailboxId,
                provider.GetRequiredService<TimeProvider>()
            );
        });
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<MailAttachmentOptions>,
                GmailAttachmentLimit
            >()
        );
        services.AddSingleton<IMailTransport, GoogleSystemMailTransport>();
        return services;
    }
}

internal sealed class GmailAttachmentLimit(
    IOptions<GoogleSystemMailOptions> google,
    IEnumerable<MailAttachmentsEnabled> enabled
) : IValidateOptions<MailAttachmentOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        MailAttachmentOptions options
    ) =>
        enabled.Any()
        && MailAttachmentPolicy.EncodedSize(options.MaximumTotalBytes)
            > google.Value.Gmail.MaximumMimeBytes
            ? ValidateOptionsResult.Fail(
                "MaximumTotalBytes does not fit the Gmail MaximumMimeBytes."
            )
            : ValidateOptionsResult.Success;
}
