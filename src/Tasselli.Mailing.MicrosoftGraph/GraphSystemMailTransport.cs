using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>One host-configured mailbox sending through an app-only Graph identity.</summary>
public sealed class GraphSystemMailOptions
{
    /// <summary>The sendMail mailbox: a user principal name or object ID.</summary>
    public string MailboxId { get; set; } = "";

    /// <summary>From addresses, compared ignoring case; any other sender fails before token acquisition or HTTP.</summary>
    public IList<string> AllowedSenders { get; set; } = [];
    public GraphMailOptions Graph { get; set; } = new();
    public GraphApplicationTokenOptions Application { get; set; } = new();

    public bool IsValid() =>
        GraphSendMail.IsMailboxId(MailboxId)
        && AllowedSenders is { Count: > 0 and <= 50 }
        && AllowedSenders.All(sender =>
            sender is { Length: > 0 and <= 320 }
            && !sender.Any(char.IsControl)
            && MailboxAddress.TryParse(sender, out _)
        )
        && Graph?.IsValid() == true
        && Application?.IsValid() == true;

    public override string ToString() => "[Graph system mail options]";
}

public sealed class GraphSystemMailTransport : IMailTransport, IDisposable
{
    private readonly GraphApplicationTokenSource _tokens;
    private readonly TimeProvider _clock;
    private readonly string _mailboxId;
    private readonly ImmutableArray<string> _allowedSenders;
    private readonly Uri _root;
    private readonly HttpClient _http;
    private readonly long _maximumMimeBytes;
    private readonly long _maximumRequestBytes;
    private readonly GraphLargeMessages? _large;
    private readonly MailAttachmentPolicy _policy;
    private readonly IMailAttachmentSource? _attachmentSource;

    public GraphSystemMailTransport(
        IOptions<GraphSystemMailOptions> options,
        GraphApplicationTokenSource tokens,
        TimeProvider clock,
        MailAttachmentPolicy? attachmentPolicy = null,
        IMailAttachmentSource? attachmentSource = null
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        GraphSystemMailOptions settings = options.Value;
        if (!settings.IsValid())
        {
            throw new OptionsValidationException(
                nameof(GraphSystemMailOptions),
                typeof(GraphSystemMailOptions),
                ["Invalid Microsoft Graph system mail configuration."]
            );
        }
        _tokens = tokens;
        _clock = clock;
        _policy = attachmentPolicy ?? MailAttachmentPolicy.Default;
        _attachmentSource = attachmentSource;
        _mailboxId = settings.MailboxId;
        _allowedSenders = [.. settings.AllowedSenders];
        _root = settings.Graph.ServiceRoot;
        _maximumMimeBytes = settings.Graph.MaximumMimeBytes;
        _maximumRequestBytes = settings.Graph.MaximumRequestBytes;
        _large = settings.Graph.LargeMessages
            ? new(settings.Graph.UploadChunkBytes)
            : null;
        _http = new HttpClient(GraphSendMail.Handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromMilliseconds(
                settings.Graph.TimeoutMilliseconds
            ),
        };
    }

    public async Task<MailSubmission> SubmitAsync(
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        GraphApplicationToken? used = null;
        try
        {
            MailRefusal.Run(message, () =>
                MailMessageComposer.RequireSender(_allowedSenders, message)
            );
            return await GraphSendMail.SubmitAsync(
                _http,
                _root,
                _mailboxId,
                message,
                new MailSizeLimit(_maximumMimeBytes),
                _maximumRequestBytes,
                _policy,
                _attachmentSource,
                null,
                _ => Task.FromResult(_large),
                _clock,
                async token =>
                {
                    used = await _tokens.GetAsync(token);
                    return used.Reveal();
                },
                _ => Task.CompletedTask,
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
            throw error.WithTransport(MailTransportNames.Graph);
        }
    }

    public void Dispose()
    {
        _http.Dispose();
    }
}

public static class GraphSystemMailRegistration
{
    /// <summary>Registers app-only Graph sendMail as the IMailTransport; use instead of AddTasselliMail.</summary>
    public static IServiceCollection AddTasselliGraphSystemMail(
        this IServiceCollection services,
        Action<GraphSystemMailOptions> configure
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
            .AddOptions<GraphSystemMailOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid Microsoft Graph system mail configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IMailTextDeriver, HtmlMailTextDeriver>();
        services.TryAddSingleton(provider => new GraphApplicationTokenSource(
            provider
                .GetRequiredService<IOptions<GraphSystemMailOptions>>()
                .Value.Application,
            provider.GetRequiredService<TimeProvider>()
        ));
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<MailAttachmentOptions>,
                GraphSystemAttachmentLimit
            >()
        );
        services.AddSingleton<IMailTransport, GraphSystemMailTransport>();
        return services;
    }
}

internal sealed class GraphSystemAttachmentLimit(
    IOptions<GraphSystemMailOptions> graph,
    IEnumerable<MailAttachmentsEnabled> enabled
) : IValidateOptions<MailAttachmentOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        MailAttachmentOptions options
    ) =>
        enabled.Any()
        && MailAttachmentPolicy.EncodedSize(options.MaximumTotalBytes)
            > graph.Value.Graph.MaximumMimeBytes
            ? ValidateOptionsResult.Fail(
                "MaximumTotalBytes does not fit the Graph MaximumMimeBytes."
            )
            : ValidateOptionsResult.Success;
}
