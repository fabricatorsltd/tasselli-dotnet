using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Tasselli.Application.Calendars;
using Tasselli.Application.Localization;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Net;
using Tasselli.Webhooks;

namespace Tasselli.Integrations.Tests;

// What a restore does not take back: the mail that people have, the calls that
// endpoints and providers answered, the alerts that the security team read.
internal sealed class OutsideWorld
    : IMailTransport,
        IWebhookHttpClientSource,
        IWebhookNameResolver,
        ISecurityAlertSink,
        IProviderTokenRevocation,
        IDisposable
{
    private readonly Endpoint _endpoint;

    // The subject of each mail.
    public ConcurrentQueue<string> Mail { get; } = new();

    // The host of the endpoint and the webhook-id.
    public ConcurrentQueue<(string Host, string Id)> Hooks { get; } = new();

    // The rule of each alert.
    public ConcurrentQueue<string> Alerts { get; } = new();

    // The client id of each revoked grant.
    public ConcurrentQueue<string> Revoked { get; } = new();

    // The provider of the grants does not answer.
    public bool ProviderIsDown { get; set; }

    // Every call to an address, in the order they came.
    public string[] Calls =>
        [
            .. Mail.Select(subject => "mail " + subject),
            .. Hooks.Select(hook => "hook " + hook.Host),
            .. Alerts.Select(rule => "alert " + rule),
            .. Revoked.Select(client => "revoked " + client),
        ];

    public string Name => "team";

    public OutsideWorld() => _endpoint = new(this);

    public Task<MailSubmission> SubmitAsync(
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        Mail.Enqueue(message.Subject);
        return Task.FromResult(
            new MailSubmission(message.MessageId, DateTimeOffset.UnixEpoch)
        );
    }

    public HttpClient Create(GuardedHttpOptions options) =>
        new(_endpoint, disposeHandler: false);

    public Task<IPAddress[]> ResolveAsync(
        string host,
        CancellationToken cancellationToken
    ) => Task.FromResult<IPAddress[]>([IPAddress.Parse("93.184.216.34")]);

    public Task DeliverAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    )
    {
        Alerts.Enqueue(alert.Rule);
        return Task.CompletedTask;
    }

    public Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationRequest request,
        CancellationToken cancellationToken
    )
    {
        if (ProviderIsDown)
        {
            return Task.FromResult(
                new ProviderTokenRevocationResult(
                    ProviderTokenRevocationOutcome.Unavailable
                )
            );
        }
        bool again = Revoked.Contains(request.OAuthClientId);
        Revoked.Enqueue(request.OAuthClientId);
        return Task.FromResult(
            new ProviderTokenRevocationResult(
                again
                    ? ProviderTokenRevocationOutcome.AlreadyInvalid
                    : ProviderTokenRevocationOutcome.Revoked
            )
        );
    }

    public void Dispose() => _endpoint.Dispose();

    private sealed class Endpoint(OutsideWorld world) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            world.Hooks.Enqueue(
                (
                    request.RequestUri!.Host,
                    request.Headers.GetValues("webhook-id").Single()
                )
            );
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}

// A key ring outside the database.
internal sealed class KeyRing : IXmlRepository
{
    private readonly ConcurrentQueue<XElement> _keys = new();

    public int Count => _keys.Count;

    public IReadOnlyCollection<XElement> GetAllElements() =>
        [.. _keys.Select(key => new XElement(key))];

    public void StoreElement(XElement element, string friendlyName) =>
        _keys.Enqueue(new XElement(element));
}

// No mailbox of the tests is idle for long.
internal sealed class NoRenewal : IMailboxGrantRenewal
{
    public Task<MailboxRenewal> RenewAsync(
        MailboxGrant grant,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();
}

internal sealed class NoCalendarRenewal : ICalendarGrantRenewal
{
    public Task<CalendarRenewal> RenewAsync(
        CalendarGrant grant,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();
}

// The subject of the mail is the key of its template.
internal sealed class KeyRenderer : IMailOutboxRenderer
{
    public Task<MailOutboxRendering> RenderAsync(
        MailOutboxEntry entry,
        System.Text.Json.JsonElement model,
        string? locale,
        System.Collections.Immutable.ImmutableArray<MailInlineImage> itemImages,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            new MailOutboxRendering(
                new LocalizedMail("en", null, entry.TemplateKey, "text", null),
                []
            )
        );
}

// The product side of the inbox: everybody sees everything and has an address.
internal sealed class OpenInbox
    : IInboxAccess,
        IInboxRecipientDirectory,
        ITranslationCatalogSource
{
    public ValueTask<InboxReader?> ResolveReaderAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<InboxReader?>(null);

    public ValueTask<InboxGroupPage> ExpandAsync(
        string scope,
        string group,
        string? cursor,
        int limit,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(new InboxGroupPage([], null));

    public ValueTask<IReadOnlySet<AuthenticationSubject>> VisibleToAsync(
        string scope,
        InboxAudience audience,
        DateTimeOffset createdAt,
        IReadOnlyCollection<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<IReadOnlySet<AuthenticationSubject>>(
            subjects.ToHashSet()
        );

    public ValueTask<IReadOnlySet<int>> VisibleItemsAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyList<(InboxAudience Audience, DateTimeOffset CreatedAt)> items,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<IReadOnlySet<int>>(
            Enumerable.Range(0, items.Count).ToHashSet()
        );

    public ValueTask<IReadOnlySet<string>> GroupLocalesAsync(
        string scope,
        string group,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<IReadOnlySet<string>>(new HashSet<string>());

    public ValueTask<IReadOnlySet<string>> VisibleTypesAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyCollection<string> types,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<IReadOnlySet<string>>(types.ToHashSet());

    public ValueTask<IReadOnlyList<InboxScopeChoice>> ScopesAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<IReadOnlyList<InboxScopeChoice>>([]);

    public ValueTask<IReadOnlyList<InboxRecipient>> ResolveAsync(
        string scope,
        IReadOnlyList<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<IReadOnlyList<InboxRecipient>>([
            .. subjects.Select(subject => new InboxRecipient(
                subject,
                "reader@example.test",
                "en",
                "UTC"
            )),
        ]);

    public Task<TranslationCatalogSnapshot?> ReadAsync(
        TranslationCatalogScope scope,
        string locale,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult<TranslationCatalogSnapshot?>(
            new(
                scope,
                locale,
                "r1",
                new Dictionary<string, string>
                {
                    ["title"] = "Title",
                    ["text"] = "Text",
                }
            )
        );
}
