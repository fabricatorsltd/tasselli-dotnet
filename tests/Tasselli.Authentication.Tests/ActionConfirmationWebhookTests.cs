using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Webhooks;
using Tasselli.Webhooks.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0001 on the webhook changes, one action name per route as the guide
// declares them, against subscriptions that live in memory.
public sealed partial class SessionHttpTests
{
    private const string HookUrl = "https://hooks.example.com/in?token=abc";

    [Fact]
    public async Task AConfirmedWebhookCreateRunsOnceAndShowsItsSecretOnce()
    {
        await using var host = new HttpFixture();
        var hooks = new MemoryWebhooks();
        var signals = new RecordingSignalWriter();
        await StartWebhooksAsync(host, hooks, signals);
        ActionConfirmationFixture store = ActionStore(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        const string path = "/webhooks/subscriptions?scope=tenant";
        var body = new { url = HookUrl, allTypes = true };

        // The guard found four distinct names at start: the routes answer.
        Assert.Equal(
            0,
            (
                await ValueAsync(
                    await caller.SendAsync(
                        HttpMethod.Get,
                        "/webhooks/subscriptions?scope=tenant",
                        null
                    )
                )
            )
                .GetProperty("subscriptions")
                .GetArrayLength()
        );

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, body)
        );
        Assert.Equal(
            "webhooks.create",
            challenge.GetProperty("action").GetString()
        );
        Assert.Equal(
            "webhook",
            challenge.GetProperty("resource").GetProperty("kind").GetString()
        );
        Assert.Equal(
            "tenant",
            challenge
                .GetProperty("resource")
                .GetProperty("displayName")
                .GetString()
        );
        Assert.Equal(0, hooks.Effects);

        string ticket = await TicketAsync(caller, challenge, null);
        JsonElement created = await ValueAsync(
            await caller.SendAsync(path, body, (TicketHeader, ticket))
        );
        Assert.StartsWith(
            "whsec_",
            created.GetProperty("secret").GetProperty("value").GetString()
        );
        Assert.Equal(1, hooks.Effects);
        Assert.Equal(
            1,
            await store.EventsAsync("Authentication.ActionTicketConsumed")
        );
        Assert.Empty(signals.Signals);

        // A resend of the lost answer is done, and shows no secret.
        using (
            HttpResponseMessage again = await caller.SendAsync(
                path,
                body,
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
            string text = await again.Content.ReadAsStringAsync();
            Assert.Contains("Authentication.ActionAlreadyCompleted", text);
            Assert.DoesNotContain("whsec_", text);
        }
        Assert.Equal(1, hooks.Effects);
        Assert.DoesNotContain(signals.Signals, signal =>
            signal.Rule == SecurityRules.ActionUnconsumed
        );
    }

    [Fact]
    public async Task EachWebhookChangeSpendsATicketOfItsOwnAction()
    {
        await using var host = new HttpFixture();
        var hooks = new MemoryWebhooks();
        var signals = new RecordingSignalWriter();
        await StartWebhooksAsync(host, hooks, signals);
        Guid id = hooks.Add("tenant", HookUrl);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string item = "/webhooks/subscriptions/" + id;
        var update = new
        {
            url = "https://hooks.example.com/moved",
            allTypes = true,
            version = 1,
        };

        // A ticket of the rotation is no ticket of the update.
        JsonElement rotation = await ChallengeAsync(
            await caller.SendAsync(item + "/secrets?scope=tenant", new { })
        );
        Assert.Equal(
            "webhooks.rotate-secret",
            rotation.GetProperty("action").GetString()
        );
        Assert.Equal(
            "hooks.example.com",
            rotation
                .GetProperty("resource")
                .GetProperty("displayName")
                .GetString()
        );
        string rotate = await TicketAsync(caller, rotation, null);
        JsonElement refused = await ChallengeAsync(
            await caller.SendAsync(
                HttpMethod.Patch,
                item + "?scope=tenant",
                update,
                (TicketHeader, rotate)
            )
        );
        Assert.Equal(
            "webhooks.update",
            refused.GetProperty("action").GetString()
        );
        Assert.Equal("changed", refused.GetProperty("reason").GetString());
        Assert.Equal(0, hooks.Effects);

        // The update's ticket is bound to its body: another URL is a new
        // request.
        string ticket = await TicketAsync(caller, refused, null);
        JsonElement moved = await ChallengeAsync(
            await caller.SendAsync(
                HttpMethod.Patch,
                item + "?scope=tenant",
                new
                {
                    url = "https://elsewhere.example.com/in",
                    allTypes = true,
                    version = 1,
                },
                (TicketHeader, ticket)
            )
        );
        Assert.Equal("changed", moved.GetProperty("reason").GetString());
        Assert.Equal(0, hooks.Effects);
        JsonElement updated = await ValueAsync(
            await caller.SendAsync(
                HttpMethod.Patch,
                item + "?scope=tenant",
                update,
                (TicketHeader, ticket)
            )
        );
        Assert.Equal(
            "https://hooks.example.com/moved",
            updated.GetProperty("url").GetString()
        );
        Assert.Equal(1, hooks.Effects);

        // The rotation's ticket was confirmed at version 1; the update moved
        // the subscription on, so it asks again, and then shows the secret once.
        JsonElement stale = await ChallengeAsync(
            await caller.SendAsync(
                item + "/secrets?scope=tenant",
                new { },
                (TicketHeader, rotate)
            )
        );
        Assert.Equal("changed", stale.GetProperty("reason").GetString());
        string fresh = await TicketAsync(caller, stale, null);
        JsonElement secret = await ValueAsync(
            await caller.SendAsync(
                item + "/secrets?scope=tenant",
                new { },
                (TicketHeader, fresh)
            )
        );
        Assert.StartsWith(
            "whsec_",
            secret.GetProperty("secret").GetProperty("value").GetString()
        );
        Assert.Equal(2, hooks.Effects);

        // Recovery across a URL change, and its replay with another body.
        var since = new { since = "2026-01-01T00:00:00Z" };
        string recover = item + "/recover-across-url-change?scope=tenant";
        JsonElement recovery = await ChallengeAsync(
            await caller.SendAsync(recover, since)
        );
        Assert.Equal(
            "webhooks.recover-across-url-change",
            recovery.GetProperty("action").GetString()
        );
        string recovered = await TicketAsync(caller, recovery, null);
        await ValueAsync(
            await caller.SendAsync(recover, since, (TicketHeader, recovered))
        );
        Assert.Equal(3, hooks.Effects);
        Assert.Equal(
            "expired",
            (
                await ChallengeAsync(
                    await caller.SendAsync(
                        recover,
                        new { since = "2025-01-01T00:00:00Z" },
                        (TicketHeader, recovered)
                    )
                )
            )
                .GetProperty("reason")
                .GetString()
        );
        Assert.Equal(3, hooks.Effects);
        Assert.DoesNotContain(signals.Signals, signal =>
            signal.Rule == SecurityRules.ActionUnconsumed
        );
    }

    [Fact]
    public async Task AWebhookChallengeNamesNothingTheCallerMayNotManage()
    {
        await using var host = new HttpFixture();
        var hooks = new MemoryWebhooks();
        await StartWebhooksAsync(host, hooks);
        Guid id = hooks.Add("other", HookUrl);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        hooks.Allowed = scope => scope == "tenant";

        foreach (
            string path in new[]
            {
                "/webhooks/subscriptions/" + id + "/secrets?scope=other",
                "/webhooks/subscriptions/" + id + "/secrets?scope=tenant",
                "/webhooks/subscriptions?scope=other",
            }
        )
        {
            using HttpResponseMessage response = await caller.SendAsync(
                path,
                new { url = HookUrl, allTypes = true }
            );
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.DoesNotContain(
                "hooks.example.com",
                await response.Content.ReadAsStringAsync()
            );
        }
        Assert.Equal(0, await RowsAsync(ActionStore(host)));
        Assert.Equal(0, hooks.Effects);
    }

    [Fact]
    public async Task ARequestTheWebhookRouteRefusesAfterConfirmationSpendsNothing()
    {
        await using var host = new HttpFixture();
        var hooks = new MemoryWebhooks();
        var signals = new RecordingSignalWriter();
        await StartWebhooksAsync(host, hooks, signals);
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = hooks.Add("tenant", HookUrl);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string path =
            "/webhooks/subscriptions/"
            + id
            + "/recover-across-url-change?scope=tenant";
        var body = new { since = "yesterday" };

        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(await caller.SendAsync(path, body)),
            null
        );
        Assert.Equal(
            "Webhooks.Invalid",
            await EnvelopeAsync(
                await caller.SendAsync(path, body, (TicketHeader, ticket)),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            0,
            await store.EventsAsync("Authentication.ActionTicketConsumed")
        );
        Assert.Equal(0, hooks.Effects);
        Assert.Empty(signals.Signals);
    }

    [Fact]
    public async Task AWebhookChangeTheServiceRefusesAfterConfirmationSpendsTheTicket()
    {
        await using var host = new HttpFixture();
        var hooks = new MemoryWebhooks();
        var signals = new RecordingSignalWriter();
        await StartWebhooksAsync(host, hooks, signals);
        ActionConfirmationFixture store = ActionStore(host);
        Guid id = hooks.Add("tenant", HookUrl);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string item = "/webhooks/subscriptions/" + id + "?scope=tenant";
        var stale = new
        {
            url = "https://hooks.example.com/moved",
            allTypes = true,
            version = 7,
        };

        // The route spends the ticket before the service finds the version
        // stale: nothing changed, and the ticket is gone.
        string ticket = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(HttpMethod.Patch, item, stale)
            ),
            null
        );
        Assert.Equal(
            "Webhooks.Conflict",
            await EnvelopeAsync(
                await caller.SendAsync(
                    HttpMethod.Patch,
                    item,
                    stale,
                    (TicketHeader, ticket)
                ),
                HttpStatusCode.Conflict
            )
        );
        Assert.Equal(0, hooks.Effects);
        Assert.Equal(
            1,
            await store.EventsAsync("Authentication.ActionTicketConsumed")
        );

        // A resend of the same body with the same ticket reads as done,
        // although the change never happened.
        using (
            HttpResponseMessage again = await caller.SendAsync(
                HttpMethod.Patch,
                item,
                stale,
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
            Assert.Contains(
                "Authentication.ActionAlreadyCompleted",
                await again.Content.ReadAsStringAsync()
            );
        }
        Assert.Equal(0, hooks.Effects);

        // A new confirmation of the corrected body works.
        var current = new
        {
            url = "https://hooks.example.com/moved",
            allTypes = true,
            version = 1,
        };
        string fresh = await TicketAsync(
            caller,
            await ChallengeAsync(
                await caller.SendAsync(HttpMethod.Patch, item, current)
            ),
            null
        );
        JsonElement updated = await ValueAsync(
            await caller.SendAsync(
                HttpMethod.Patch,
                item,
                current,
                (TicketHeader, fresh)
            )
        );
        Assert.Equal(2, updated.GetProperty("version").GetInt64());
        Assert.Equal(1, hooks.Effects);
        Assert.Empty(signals.Signals);
    }

    [Fact]
    public async Task WebhookChangesWithoutAnActionNeedNoTicket()
    {
        await using var host = new HttpFixture();
        var hooks = new MemoryWebhooks();
        await StartWebhooksAsync(host, hooks, confirm: false);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement created = await ValueAsync(
            await caller.SendAsync(
                "/webhooks/subscriptions?scope=tenant",
                new { url = HookUrl, allTypes = true }
            )
        );
        Assert.StartsWith(
            "whsec_",
            created.GetProperty("secret").GetProperty("value").GetString()
        );
        Assert.Equal(1, hooks.Effects);
    }

    private static Task StartWebhooksAsync(
        HttpFixture host,
        MemoryWebhooks hooks,
        RecordingSignalWriter? signals = null,
        bool confirm = true
    ) =>
        StartActionAsync(
            host,
            app =>
            {
                app.UseTasselliActionConfirmation();
                WebhookRoutes routes = app.MapTasselliWebhooks(
                    "/webhooks",
                    "webhooks",
                    "webhooks"
                );
                if (confirm)
                {
                    routes.Create.RequireTasselliActionConfirmation(
                        "webhooks.create",
                        ConfirmWebhookChange
                    );
                    routes.Update.RequireTasselliActionConfirmation(
                        "webhooks.update",
                        ConfirmWebhookChange
                    );
                    routes.RotateSecret.RequireTasselliActionConfirmation(
                        "webhooks.rotate-secret",
                        ConfirmWebhookChange
                    );
                    routes.RecoverAcrossUrlChange.RequireTasselliActionConfirmation(
                        "webhooks.recover-across-url-change",
                        ConfirmWebhookChange
                    );
                }
            },
            more: services =>
            {
                services.AddSingleton<IWebhookSubscriptions>(hooks);
                services.AddSingleton<IWebhookAccess>(hooks);
                services
                    .AddAuthorizationBuilder()
                    .AddPolicy("webhooks", policy =>
                        policy.RequireAuthenticatedUser()
                    );
                if (signals is not null)
                {
                    services.AddSingleton<ISecuritySignalWriter>(signals);
                }
            }
        );

    // The policy the guide shows: the scope and the body as sent are bound,
    // and the target is resolved as the routes check it.
    private static void ConfirmWebhookChange(ActionConfirmationPolicy action)
    {
        action.Describe = context =>
        {
            WebhookWriteInput input = context.Argument<WebhookWriteInput>(0);
            return new ActionRequest(
                [new("webhook", input.SubscriptionId?.ToString() ?? "new")],
                ActionPayload
                    .Create()
                    .Add("scope", input.Scope)
                    .Add("body", input.Body)
            );
        };
        action.Resolve = async (context, request, cancellationToken) =>
            await context
                .Argument<WebhookWriteInput>(0)
                .ResolveAsync(context.User, cancellationToken)
                is { } target
                ? new ActionState([new(target.Version, target.DisplayName)])
                : null;
    }

    // Subscriptions in memory; only the routes the tests call are served.
    private sealed class MemoryWebhooks : IWebhookSubscriptions, IWebhookAccess
    {
        private int _effects;

        public ConcurrentDictionary<Guid, WebhookSubscription> Items { get; } =
            new();

        public Func<string, bool> Allowed { get; set; } = _ => true;

        public int Effects => Volatile.Read(ref _effects);

        public Guid Add(string scope, string url)
        {
            WebhookSubscription subscription = Subscription(
                Guid.NewGuid(),
                scope,
                new Uri(url),
                1
            );
            Items[subscription.Id] = subscription;
            return subscription.Id;
        }

        public ValueTask<bool> CanManageAsync(
            ClaimsPrincipal caller,
            string scope,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(Allowed(scope));

        public Task<IReadOnlyList<WebhookSubscription>> ListAsync(
            string scope,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<IReadOnlyList<WebhookSubscription>>([
                .. Items.Values.Where(item => item.Scope == scope),
            ]);

        public Task<WebhookSubscription?> GetAsync(
            string scope,
            Guid id,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                Items.TryGetValue(id, out WebhookSubscription? item)
                && item.Scope == scope
                    ? item
                    : null
            );

        public Task<(
            WebhookSubscription Subscription,
            WebhookSecretIssued Secret
        )> CreateAsync(
            string scope,
            WebhookSubscriptionRequest request,
            CancellationToken cancellationToken
        )
        {
            WebhookSubscription subscription = Subscription(
                Guid.NewGuid(),
                scope,
                request.Url,
                1
            );
            Items[subscription.Id] = subscription;
            Interlocked.Increment(ref _effects);
            return Task.FromResult((subscription, Secret()));
        }

        public Task<WebhookSubscription> UpdateAsync(
            string scope,
            Guid id,
            WebhookSubscriptionRequest request,
            long version,
            CancellationToken cancellationToken
        )
        {
            WebhookSubscription item = Find(scope, id);
            if (item.Version != version)
            {
                throw new WebhookException(WebhookErrors.Conflict);
            }
            WebhookSubscription changed = item with
            {
                Url = request.Url,
                Version = version + 1,
            };
            Items[id] = changed;
            Interlocked.Increment(ref _effects);
            return Task.FromResult(changed);
        }

        public Task<WebhookSecretIssued> RotateSecretAsync(
            string scope,
            Guid id,
            TimeSpan? overlap,
            CancellationToken cancellationToken
        )
        {
            WebhookSubscription item = Find(scope, id);
            Items[id] = item with { Version = item.Version + 1 };
            Interlocked.Increment(ref _effects);
            return Task.FromResult(Secret());
        }

        public Task<WebhookRecovery> RecoverAsync(
            string scope,
            Guid id,
            DateTimeOffset since,
            bool acrossUrlChange,
            CancellationToken cancellationToken
        )
        {
            Find(scope, id);
            Interlocked.Increment(ref _effects);
            return Task.FromResult(new WebhookRecovery(0, 0, 0, false));
        }

        public Task<IReadOnlyList<WebhookTypeInfo>> TypesAsync(
            string scope,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<WebhookSubscription> SetEnabledAsync(
            string scope,
            Guid id,
            bool enabled,
            long version,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task DeleteAsync(
            string scope,
            Guid id,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<WebhookSecretIssued> ImportSecretAsync(
            string scope,
            Guid id,
            string secret,
            TimeSpan? overlap,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task ExpireSecretAsync(
            string scope,
            Guid id,
            Guid secretId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<Guid> SendTestAsync(
            string scope,
            Guid id,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<WebhookDeliveryPage> ListDeliveriesAsync(
            string scope,
            Guid id,
            WebhookDeliveryFilter filter,
            string? after,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<WebhookDeliveryDetail?> GetDeliveryAsync(
            string scope,
            Guid deliveryId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task RedeliverAsync(
            string scope,
            Guid deliveryId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PurgeScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        private WebhookSubscription Find(string scope, Guid id) =>
            Items.TryGetValue(id, out WebhookSubscription? item)
            && item.Scope == scope
                ? item
                : throw new WebhookException(WebhookErrors.NotFound);

        private static WebhookSecretIssued Secret() =>
            new(Guid.NewGuid(), "whsec_" + Guid.NewGuid().ToString("N"));

        private static WebhookSubscription Subscription(
            Guid id,
            string scope,
            Uri url,
            long version
        ) =>
            new(
                id,
                scope,
                url,
                [],
                true,
                null,
                WebhookSubscriptionState.Enabled,
                null,
                DateTimeOffset.UnixEpoch,
                DateTimeOffset.UnixEpoch,
                null,
                null,
                [],
                version
            );
    }
}
