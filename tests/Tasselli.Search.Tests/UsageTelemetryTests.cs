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
