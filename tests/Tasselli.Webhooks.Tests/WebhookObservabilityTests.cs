using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Detection;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookObservabilityTests
{
    private const string Url = "http://hooks.example.com:8080/in?token=abc";

    [Fact]
    public async Task EveryManagementChangeAppendsOneAuditEntryWithTheOriginOnly()
    {
        var trail = new CapturedTrail();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
            {
                services.AddSingleton<IAuditTrail>(trail);
                services.AddSingleton<IAuditActorSource>(
                    new Author("acct-author")
                );
            });
        IWebhookSubscriptions service =
            fixture.Services.GetRequiredService<IWebhookSubscriptions>();
        (WebhookSubscription subscription, WebhookSecretIssued first) =
            await service.CreateAsync(
                "tenant",
                new WebhookSubscriptionRequest(new Uri(Url), [])
                {
                    AllTypes = true,
                },
                default
            );
        Guid id = subscription.Id;
        WebhookSubscription typesOnly = await service.UpdateAsync(
            "tenant",
            id,
            new WebhookSubscriptionRequest(
                new Uri(Url),
                [WebhookStoreFixture.Type]
            ),
            1,
            default
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        WebhookSubscription moved = await service.UpdateAsync(
            "tenant",
            id,
            new WebhookSubscriptionRequest(
                new Uri("http://hooks.example.com:8080/moved?secret=zzz"),
                [WebhookStoreFixture.Type]
            ),
            typesOnly.Version,
            default
        );
        WebhookSubscription disabled = await service.SetEnabledAsync(
            "tenant",
            id,
            false,
            moved.Version,
            default
        );
        WebhookSubscription enabled = await service.SetEnabledAsync(
            "tenant",
            id,
            true,
            disabled.Version,
            default
        );
        WebhookSecretIssued rotated = await service.RotateSecretAsync(
            "tenant",
            id,
            null,
            default
        );
        string imported =
            Tasselli.Kernel.Webhooks.StandardWebhookSigner.GenerateSecret();
        WebhookSecretIssued second = await service.ImportSecretAsync(
            "tenant",
            id,
            imported,
            null,
            default
        );
        await service.ExpireSecretAsync("tenant", id, first.SecretId, default);
        // Expiring it again changes nothing and appends no entry.
        await service.ExpireSecretAsync("tenant", id, first.SecretId, default);
        await service.SendTestAsync("tenant", id, default);
        await fixture.PublishAsync();
        await fixture.PassAsync();
        WebhookDeliveryRecord delivered = (
            await fixture.DeliveriesAsync()
        ).Single(row =>
            !row.Ping && row.State == WebhookDeliveryState.Delivered
        );
        await service.RedeliverAsync("tenant", delivered.Id, default);
        await service.RecoverAsync(
            "tenant",
            id,
            fixture.Clock.GetUtcNow().AddDays(-1),
            false,
            default
        );
        await service.RecoverAsync(
            "tenant",
            id,
            fixture.Clock.GetUtcNow().AddDays(-1),
            true,
            default
        );
        await service.DeleteAsync("tenant", id, default);
        await service.PurgeScopeAsync("tenant", default);
        // A system change: the maintenance disables a failing subscription.
        Guid failing = await fixture.SubscribeAsync("other");
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == failing)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.FailingSinceUtcTicks,
                            (long?)(now - TimeSpan.FromDays(6).Ticks)
                        )
                        .SetProperty(row => row.FailureCount, 12)
                );
        }
        await fixture.Worker().MaintainAsync(default);
        Assert.Equal(
            [
                "webhooks.subscription-created",
                "webhooks.subscription-updated",
                "webhooks.url-changed",
                "webhooks.subscription-disabled",
                "webhooks.subscription-enabled",
                "webhooks.secret-rotated",
                "webhooks.secret-imported",
                "webhooks.secret-expired",
                "webhooks.test-sent",
                "webhooks.redelivered",
                "webhooks.recovered",
                "webhooks.recovered-across-url-change",
                "webhooks.subscription-deleted",
                "webhooks.scope-purged",
                "webhooks.subscription-auto-disabled",
            ],
            trail.Drafts.Select(draft => draft.Reason!.Code)
        );
        Assert.All(trail.Drafts, draft =>
            Assert.Equal("tasselli.webhook-subscription", draft.EntityType)
        );
        Assert.Equal(id.ToString("D"), trail.Drafts[0].EntityKey);
        Assert.Equal("tenant", trail.Drafts[13].EntityKey);
        Assert.Equal(failing.ToString("D"), trail.Drafts[14].EntityKey);
        string text = JsonSerializer.Serialize(
            trail
                .Drafts.SelectMany(draft => draft.Changes)
                .Select(change => new
                {
                    change.Name,
                    change.OldValue,
                    change.NewValue,
                })
        );
        Assert.Contains(
            "http://hooks.example.com:8080",
            text,
            StringComparison.Ordinal
        );
        foreach (
            string leaked in new[]
            {
                "token",
                "abc",
                "/in",
                "moved",
                "zzz",
                "whsec_",
                first.Secret,
                rotated.Secret,
                second.Secret,
                imported,
            }
        )
        {
            Assert.DoesNotContain(leaked, text, StringComparison.Ordinal);
        }
        _ = enabled;
    }

    [Fact]
    public async Task AnAuditFailureLeavesTheChangeUncommitted()
    {
        var trail = new CapturedTrail { Throw = true };
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<IAuditTrail>(trail)
            );
        IWebhookSubscriptions service =
            fixture.Services.GetRequiredService<IWebhookSubscriptions>();
        await Assert.ThrowsAsync<AuditException>(() =>
            service.CreateAsync(
                "tenant",
                new WebhookSubscriptionRequest(new Uri(Url), [])
                {
                    AllTypes = true,
                },
                default
            )
        );
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookSubscriptionRecord>().CountAsync()
            )
        );
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookSecretRecord>().CountAsync()
            )
        );
    }

    [Fact]
    public async Task TheAuthorsKeyIsStoredForTheErasureAndWithoutAnActorSourceIsNull()
    {
        await using WebhookStoreFixture withActor =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<IAuditActorSource>(
                    new Author("acct-author")
                )
            );
        IWebhookSubscriptions service =
            withActor.Services.GetRequiredService<IWebhookSubscriptions>();
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            new WebhookSubscriptionRequest(new Uri(Url), [])
            {
                AllTypes = true,
            },
            default
        );
        WebhookSubscriptionRecord record = await withActor.SubscriptionAsync(
            subscription.Id
        );
        Assert.Equal("acct-author", record.CreatedBy);
        Assert.Equal("acct-author", record.UpdatedBy);
        await using WebhookStoreFixture without =
            await WebhookStoreFixture.CreateAsync();
        (WebhookSubscription other, _) = await without
            .Services.GetRequiredService<IWebhookSubscriptions>()
            .CreateAsync(
                "tenant",
                new WebhookSubscriptionRequest(new Uri(Url), [])
                {
                    AllTypes = true,
                },
                default
            );
        Assert.Null((await without.SubscriptionAsync(other.Id)).CreatedBy);
    }

    [Fact]
    public async Task ARefusedUrlChangeNamesTheSubscriptionAndNoUrl()
    {
        var signals = new CapturedSignals();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
            );
        IWebhookSubscriptions service =
            fixture.Services.GetRequiredService<IWebhookSubscriptions>();
        (WebhookSubscription subscription, _) = await service.CreateAsync(
            "tenant",
            new WebhookSubscriptionRequest(new Uri(Url), [])
            {
                AllTypes = true,
            },
            default
        );
        await Assert.ThrowsAsync<WebhookException>(() =>
            service.UpdateAsync(
                "tenant",
                subscription.Id,
                new WebhookSubscriptionRequest(
                    new Uri("http://127.0.0.1:8080/a?token=abc"),
                    []
                )
                {
                    AllTypes = true,
                },
                subscription.Version,
                default
            )
        );
        SecuritySignal signal = Assert.Single(signals.Written);
        Assert.Equal("tasselli.webhook.url-refused", signal.Rule);
        Assert.Contains(
            subscription.Id.ToString("D"),
            signal.Detail,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "127.0.0.1",
            signal.Detail,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("token", signal.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARefusedUrlRaisesOneLowSignalPerScopeAndHour()
    {
        var signals = new CapturedSignals();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
            );
        IWebhookSubscriptions service =
            fixture.Services.GetRequiredService<IWebhookSubscriptions>();
        var bad = new WebhookSubscriptionRequest(
            new Uri("http://127.0.0.1:8080/a"),
            []
        )
        {
            AllTypes = true,
        };
        for (int index = 0; index < 3; index++)
        {
            await Assert.ThrowsAsync<WebhookException>(() =>
                service.CreateAsync("tenant", bad, default)
            );
        }
        await Assert.ThrowsAsync<WebhookException>(() =>
            service.CreateAsync("other", bad, default)
        );
        Assert.Equal(2, signals.Written.Count);
        Assert.All(signals.Written, signal =>
        {
            Assert.Equal("tasselli.webhook.url-refused", signal.Rule);
            Assert.Equal(SecuritySeverity.Low, signal.Severity);
            Assert.DoesNotContain(
                "127.0.0.1",
                signal.Detail,
                StringComparison.Ordinal
            );
        });
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));
        await Assert.ThrowsAsync<WebhookException>(() =>
            service.CreateAsync("tenant", bad, default)
        );
        Assert.Equal(3, signals.Written.Count);
    }

    [Fact]
    public async Task TheMeterCountsWithTagsThatNameNoTenant()
    {
        var seen =
            new List<(string Instrument, string[] Tags, object? Value)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            // The queue gauges have their own tests, which can run meanwhile.
            if (
                instrument.Meter.Name == "Tasselli.Webhooks"
                && !instrument.IsObservable
            )
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) =>
            {
                lock (seen)
                {
                    seen.Add(
                        (
                            instrument.Name,
                            [
                                .. tags.ToArray()
                                    .Select(tag => tag.Key + "=" + tag.Value),
                            ],
                            value
                        )
                    );
                }
            }
        );
        listener.SetMeasurementEventCallback<double>(
            (instrument, value, tags, _) =>
            {
                lock (seen)
                {
                    seen.Add(
                        (
                            instrument.Name,
                            [
                                .. tags.ToArray()
                                    .Select(tag => tag.Key + "=" + tag.Value),
                            ],
                            value
                        )
                    );
                }
            }
        );
        listener.Start();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid subscription = await fixture.SubscribeAsync(
            "tenant-secret-name",
            "http://hooks.example.com:8080/private-path"
        );
        await fixture.PublishAsync("tenant-secret-name");
        await fixture.PublishAsync("tenant-secret-name", sourceKey: "dup");
        await fixture.PublishAsync("tenant-secret-name", sourceKey: "dup");
        await fixture.PassAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        await fixture.PublishAsync("tenant-secret-name");
        await fixture.PassAsync();
        string[] names;
        string[] tags;
        lock (seen)
        {
            names = [.. seen.Select(item => item.Instrument).Distinct()];
            tags = [.. seen.SelectMany(item => item.Tags).Distinct()];
        }
        Assert.Contains("tasselli.webhooks.published", names);
        Assert.Contains("tasselli.webhooks.attempts", names);
        Assert.Contains("tasselli.webhooks.deliveries.completed", names);
        Assert.Contains("tasselli.webhooks.attempt.duration", names);
        Assert.Contains("outcome=stored", tags);
        Assert.Contains("outcome=duplicate", tags);
        Assert.Contains("class=delivered", tags);
        Assert.Contains("class=status", tags);
        Assert.Contains("reason=delivered", tags);
        Assert.All(tags, tag =>
            Assert.Matches("^(outcome|class|reason|decision)=[a-z-]+$", tag)
        );
        Assert.DoesNotContain(tags, tag =>
            tag.Contains("tenant", StringComparison.Ordinal)
            || tag.Contains("hooks", StringComparison.Ordinal)
        );
        _ = subscription;
    }

    // A value without a case of its own would count under a wrong name.
    [Fact]
    public void EveryEnumValueHasItsOwnMetricName()
    {
        AssertNames<WebhookAttemptClass>(WebhookTelemetry.Name);
        AssertNames<WebhookDisableReason>(WebhookTelemetry.Name);
        AssertNames<WebhookSubscriptionState>(WebhookTelemetry.Name);
        AssertNames<WebhookDeliveryEndReason>(value =>
            WebhookTelemetry.Name(value)
        );
        Assert.Equal("delivered", WebhookTelemetry.Name(null));
        Assert.Equal(
            WebhookTelemetry.Unknown,
            WebhookTelemetry.Name((WebhookDisableReason)99)
        );
    }

    [Fact]
    public async Task TheGateCountsEachDecision()
    {
        // The meter is shared by the process; only this test's flow counts.
        var own = new AsyncLocal<bool> { Value = true };
        var seen = new ConcurrentQueue<string>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Name == "tasselli.webhooks.gate")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, _, tags, _) =>
            {
                if (own.Value)
                {
                    seen.Enqueue(tags[0].Key + "=" + tags[0].Value);
                }
            }
        );
        listener.Start();
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<IWebhookDeliveryGate>(gate)
            );
        foreach (int decision in new[] { 1, 2, 3, 0 })
        {
            gate.Decision = (WebhookGateDecision)decision;
            await fixture.SubscribeAsync("s" + decision);
            await fixture.PublishAsync("s" + decision);
            await fixture.PassAsync();
        }
        Assert.Equal(
            [
                "decision=send",
                "decision=skip",
                "decision=disable",
                "decision=failed",
            ],
            seen
        );
    }

    private static void AssertNames<TEnum>(Func<TEnum, string> name)
        where TEnum : struct, Enum =>
        Assert.All(Enum.GetValues<TEnum>(), value =>
            Assert.Equal(
                JsonNamingPolicy.KebabCaseLower.ConvertName(value.ToString()),
                name(value)
            )
        );

    private sealed class Author(string key) : IAuditActorSource
    {
        public ValueTask<AuditActor?> GetCurrentAsync(
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<AuditActor?>(
                new AuditActor(key, AuditActorKind.User)
            );
    }

    private sealed class CapturedTrail : IAuditTrail
    {
        public List<AuditEntryDraft> Drafts { get; } = [];

        public bool Throw { get; set; }

        public ValueTask AppendAsync(
            DbContext context,
            AuditEntryDraft draft,
            CancellationToken cancellationToken
        )
        {
            if (Throw)
            {
                throw new AuditException(AuditErrorCodes.ActorMissing);
            }
            lock (Drafts)
            {
                Drafts.Add(draft);
            }
            return ValueTask.CompletedTask;
        }
    }

    private sealed class CapturedSignals : ISecuritySignalWriter
    {
        public List<SecuritySignal> Written { get; } = [];

        public bool TryWrite(SecuritySignal signal)
        {
            lock (Written)
            {
                Written.Add(signal);
            }
            return true;
        }
    }
}
