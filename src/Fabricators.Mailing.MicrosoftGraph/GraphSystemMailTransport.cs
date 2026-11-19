using System.Collections.Immutable;
using Fabricators.Application.Mailing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Mailing.MicrosoftGraph;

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

    public GraphSystemMailTransport(
        IOptions<GraphSystemMailOptions> options,
        GraphApplicationTokenSource tokens,
        TimeProvider clock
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
        _mailboxId = settings.MailboxId;
        _allowedSenders = [.. settings.AllowedSenders];
        _root = settings.Graph.ServiceRoot;
        _maximumMimeBytes = settings.Graph.MaximumMimeBytes;
        _maximumRequestBytes = settings.Graph.MaximumRequestBytes;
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
            MailMessageComposer.RequireSender(_allowedSenders, message);
            return await GraphSendMail.SubmitAsync(
                _http,
                _root,
                _mailboxId,
                message,
                new MailSizeLimit(_maximumMimeBytes),
                _maximumRequestBytes,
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
    /// <summary>Registers app-only Graph sendMail as the IMailTransport; use instead of AddFabricatorsMail.</summary>
    public static IServiceCollection AddFoundationGraphSystemMail(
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
                "An IMailTransport is already registered. Register one of AddFabricatorsMail, AddFoundationGraphSystemMail or AddFoundationGoogleSystemMail."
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
        services.AddSingleton<IMailTransport, GraphSystemMailTransport>();
        return services;
    }
}
