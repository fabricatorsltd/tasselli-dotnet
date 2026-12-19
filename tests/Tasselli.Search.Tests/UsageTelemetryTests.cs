using System.Net;
using Tasselli.Application.Scoping;
using Tasselli.Application.Usage;
using static Tasselli.Search.Tests.UsageHarness;

namespace Tasselli.Search.Tests;

[Collection("Search meters")]
public sealed class UsageTelemetryTests
{
    [Fact]
    public async Task AnItemIdASubjectAndAScopeNeverReachAMetricOrALog()
    {
        using MeterSink meters = new();
        const string item = "order:canary-item-77";
        await using UsageHarness h = await CreateAsync(StoreKind.Sqlite);
        WorkScope scope = Scope(
            "canary-tenant-5",
            "canary-company",
            "canary-app"
        );
        h.Resolver.Show(Record(item));
        await h.RecordAsync(Caller(), scope, Record(item));
        h.Clock.Advance(TimeSpan.FromMinutes(2));
        await h.RecordAsync(Caller(), scope, Record(item));
        await h.RecordAsync(Caller(impersonated: true), scope, Record(item));
        await h.FrequentAsync(Caller(), scope);
        await h.RecentAsync(Caller(impersonated: true), scope);
        h.Resolver.Override = (_, _) =>
            throw new InvalidOperationException(item);
        await h.RecentAsync(Caller(), scope);
        h.Database!.Faults.On = true;
        await Assert.ThrowsAsync<UsageException>(() =>
            h.RecordAsync(Caller(), scope, Record(item))
        );
        h.Database.Faults.On = false;
        await h.With(memory => memory.SetEnabledAsync(Caller(), false));
        await h.RecordAsync(Caller(), scope, Record(item));

        string everything = meters.Everything + "\n" + h.Logs.All;

        foreach (
            string canary in new[]
            {
                item,
                "canary-item",
                "canary-tenant",
                "canary-company",
                "canary-app",
                UsageKeys.SubjectKey(Subject(1)),
                UsageKeys.ScopeKey(scope),
                Subject(1).UserId.ToString("D"),
            }
        )
        {
            Assert.DoesNotContain(canary, everything, StringComparison.Ordinal);
        }
        Assert.True(
            meters.Count(
                "tasselli.usage.events",
                ("tasselli.usage.result", "counted")
            ) >= 2
        );
        Assert.True(
            meters.Count(
                "tasselli.usage.events",
                ("tasselli.usage.result", "ignored")
            ) >= 2
        );
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.usage.reads",
                ("tasselli.usage.read", "recent"),
                ("tasselli.usage.outcome", "resolver_failed")
            )
        );
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.usage.reads",
                ("tasselli.usage.read", "recent"),
                ("tasselli.usage.outcome", "impersonated")
            )
        );
        Assert.True(
            meters.Count(
                "tasselli.usage.refusals",
                ("tasselli.usage.reason", "unavailable")
            ) >= 1
        );
    }

    [Fact]
    public async Task ARefusalOverHttpIsCountedOnceWithADocumentedReason()
    {
        using MeterSink meters = new();
        await using ApiHost host = await ApiHost.StartAsync();
        using HttpClient anna = host.Client(ApiHost.Caller());
        using HttpClient unscoped = host.Client(
            ApiHost.Caller(),
            scope: "none"
        );
        using HttpClient failing = host.Client(ApiHost.Caller(), scope: "fail");
        using HttpClient staff = host.Client(
            ApiHost.Caller(1, impersonated: true)
        );

        // The service refuses the limit; the route refuses the rest.
        using HttpResponseMessage limit = await anna.GetAsync(
            ApiHost.UsagePath + "/recent?limit=999"
        );
        using HttpResponseMessage kind = await anna.GetAsync(
            ApiHost.UsagePath + "/recent?kind=Page"
        );
        using HttpResponseMessage noScope = await unscoped.GetAsync(
            ApiHost.UsagePath + "/recent"
        );
        using HttpResponseMessage down = await failing.GetAsync(
            ApiHost.UsagePath + "/recent"
        );
        using StringContent off = new(
            """{"enabled":false}""",
            System.Text.Encoding.UTF8,
            "application/json"
        );
        using HttpResponseMessage settings = await staff.PostAsync(
            ApiHost.UsagePath + "/settings",
            off
        );

        Assert.Equal(HttpStatusCode.BadRequest, limit.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, kind.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, noScope.StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, down.StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, settings.StatusCode);
        foreach (
            (string reason, int count) in new[]
            {
                ("invalid", 2),
                ("forbidden", 1),
                ("unavailable", 1),
                ("impersonated", 1),
            }
        )
        {
            Assert.Equal(
                count,
                meters.Count(
                    "tasselli.usage.refusals",
                    ("tasselli.usage.reason", reason)
                )
            );
        }
        Assert.Equal(5, meters.Count("tasselli.usage.refusals"));
    }

    [Fact]
    public async Task TheCapEvictionsAndTheSweepExpiriesAreCounted()
    {
        using MeterSink meters = new();
        await using UsageHarness h = await CreateAsync(StoreKind.Memory, o =>
            o.MaximumEntriesPerScope = 50
        );
        WorkScope scope = Scope();
        for (int index = 0; index < 55; index++)
        {
            h.Clock.Advance(TimeSpan.FromMinutes(2));
            await h.RecordAsync(Caller(), scope, Page("k" + index));
        }
        h.Clock.Advance(TimeSpan.FromDays(100));

        await h.SweepAsync();

        Assert.Equal(5, meters.Count("tasselli.usage.evictions"));
        Assert.Equal(50, meters.Count("tasselli.usage.expiries"));
    }
}
