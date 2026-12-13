using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class AccessStoreTelemetryCollection
{
    public const string Name = "Access store telemetry";
}

// Every failed read of the zone store or the zone source is counted once.
// The counter is process-wide, so these tests run alone.
[Collection(AccessStoreTelemetryCollection.Name)]
public sealed class AccessStoreTelemetryTests
{
    private const string Tenant = AccessStoreFixture.Tenant;

    [Fact]
    public async Task AFailedStoreReadIsCounted()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = new(
            f.Store(),
            f.Host,
            null,
            f.Clock
        );
        f.Down = true;

        Assert.Equal(
            1,
            await CountAsync(async () =>
                Assert.Null(await snapshots.GetAsync(Tenant, default))
            )
        );
    }

    [Fact]
    public async Task AFailedSourceReadIsCounted()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        var source = new FailingSource();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = new(
            f.Store(source: source),
            f.Host,
            null,
            f.Clock
        );
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(source: source);

        Assert.Equal(
            1,
            await CountAsync(async () =>
                Assert.Null(await snapshots.GetAsync(Tenant, default))
            )
        );
        Assert.Equal(
            1,
            await CountAsync(async () =>
            {
                StrongAuthenticationException error =
                    await Assert.ThrowsAsync<StrongAuthenticationException>(
                        () =>
                            store.PutRuleAsync(
                                Tenant,
                                Rule(
                                    "fresh",
                                    AccessOutcome.Deny,
                                    AccessPoint.StepUp
                                ),
                                f.ByStaff,
                                default
                            )
                    );
                Assert.Equal(
                    "Authentication.AccessPolicyUnavailable",
                    error.Code
                );
            })
        );
    }

    private static async Task<long> CountAsync(Func<Task> action)
    {
        long counted = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Name == "tasselli.access.zone_store.errors")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => Interlocked.Add(ref counted, value)
        );
        listener.Start();
        await action();
        return Interlocked.Read(ref counted);
    }

    private sealed class FailingSource : IAccessZoneSource
    {
        public ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("down");
    }
}
