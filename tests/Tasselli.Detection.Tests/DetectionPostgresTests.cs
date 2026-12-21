using Xunit.Abstractions;

namespace Tasselli.Integrations.Tests;

// The concurrency reference of the detection stores (design 10.3): the
// scenarios of DetectionProviderTests on a real PostgreSQL server, plus two
// provisioner nodes racing the shard CAS. Run by `scripts/verify.sh postgres`.
[Collection(DecoyRegistryCollection.Name)]
public sealed class DetectionPostgresTests(ITestOutputHelper output)
{
    private const string Placement = "tenant-pg";

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionAtMaxPerPlacement16FiltersAllThreeKeyTypes()
    {
        await ProviderScenarios.PlacementExclusionAsync(
            DetectionProvider.Postgres,
            16
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionAtMaxPerPlacement64FiltersAllThreeKeyTypes()
    {
        await ProviderScenarios.PlacementExclusionAsync(
            DetectionProvider.Postgres,
            64
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionAtMaxGlobalExclusion1000FiltersAllThreeKeyTypes()
    {
        await ProviderScenarios.GlobalExclusionAsync(
            DetectionProvider.Postgres,
            1_000
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionAtMaxGlobalExclusion1500FiltersAllThreeKeyTypes()
    {
        await ProviderScenarios.GlobalExclusionAsync(
            DetectionProvider.Postgres,
            1_500
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionSendsOneArrayParameterPerList()
    {
        await ProviderScenarios.ExclusionParameterCountsAsync(
            DetectionProvider.Postgres
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresExclusionQueryAcceptsTheImmutableArrayInline()
    {
        await ProviderScenarios.InlineImmutableArrayAsync(
            DetectionProvider.Postgres
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresTwoDispatchersNeverDeliverARowTwice()
    {
        await ProviderScenarios.TwoDispatchersAsync(
            DetectionProvider.Postgres,
            output.WriteLine
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresALostClaimRaceChangesNothing()
    {
        await ProviderScenarios.ClaimRaceAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresTheNextDueTimeIsTheEarliestRetryOrLeaseExpiryAhead()
    {
        await ProviderScenarios.NextDueAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresSeverityCountersKeepCriticalAdmittedUnderALowFloodAcrossTwoStores()
    {
        await ProviderScenarios.FloodAsync(
            DetectionProvider.Postgres,
            output.WriteLine
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresSourceAndPlacementCapsHoldAcrossTwoFlushingStores()
    {
        await ProviderScenarios.CapsAsync(
            DetectionProvider.Postgres,
            output.WriteLine
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresCriticalIsFlushedBeforeALowBacklog()
    {
        await ProviderScenarios.CriticalFirstAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentFlushesCountEveryHitOnTheSameMarkers()
    {
        await ProviderScenarios.MarkerHitsAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresRetentionPurgesBeyondOneBatchOfKeys()
    {
        await ProviderScenarios.RetentionAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresErasureWorksAcrossTagChunks()
    {
        await ProviderScenarios.ErasureAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresRegistryCasLetsExactlyOneWriterWin()
    {
        await ProviderScenarios.RegistryCasAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresSweepReadsKeysInChunksOfAThousand()
    {
        await ProviderScenarios.SweepChunksAsync(DetectionProvider.Postgres);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresSweepMatchesSlotAndLegacySubjectTags()
    {
        await ProviderScenarios.SweepTagsAsync(DetectionProvider.Postgres);
    }

    // Two nodes of one registry database provision the same placement at the
    // same moment: the shard CAS lets each decoy be claimed once, so the
    // placement holds exactly what was asked and every product row and
    // PasswordSet row is written once.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresTwoProvisionersNeverCreateADecoyTwice()
    {
        await using DecoyHost first = await DecoyHost.StartAsync(
            provider: DetectionProvider.Postgres
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );

        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task[] races =
        [
            Task.Run(async () =>
            {
                await gate.Task;
                await first.Provisioner.EnsureAccountsAsync(
                    Placement,
                    3,
                    default
                );
            }),
            Task.Run(async () =>
            {
                await gate.Task;
                await second.Provisioner.EnsureAccountsAsync(
                    Placement,
                    3,
                    default
                );
            }),
        ];
        gate.SetResult();
        await Task.WhenAll(races);
        await second.Catalog.RefreshAsync(default);
        Assert.Equal(3, second.Catalog.Snapshot.EntriesOf(Placement).Length);

        await first.RunAllDueAsync(second);

        Assert.Equal(
            3,
            first.Writer.Created.Count + second.Writer.Created.Count
        );
        Assert.Equal(3, await first.PasswordSetCountAsync());
        output.WriteLine(
            $"Postgres: {first.Writer.Created.Count} rows created by the first node, {second.Writer.Created.Count} by the second."
        );
    }

    // Both nodes plan more decoys for several placements at once, so some
    // placements share a shard: no placement exceeds its count and the
    // shards open under their stored versions on a third, fresh node.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresProvisionersAcrossPlacementsLeaveOneConsistentRegistry()
    {
        await using DecoyHost first = await DecoyHost.StartAsync(
            provider: DetectionProvider.Postgres
        );
        await using DecoyHost second = await DecoyHost.StartAsync(
            shared: first
        );
        string[] placements =
        [
            .. Enumerable.Range(0, 12).Select(index => "tenant-" + index),
        ];

        await Task.WhenAll(
            placements.SelectMany(placement =>
                new[]
                {
                    Task.Run(() =>
                        first.Provisioner.EnsureAccountsAsync(
                            placement,
                            2,
                            default
                        )
                    ),
                    Task.Run(() =>
                        second.Provisioner.EnsureAccountsAsync(
                            placement,
                            2,
                            default
                        )
                    ),
                }
            )
        );

        await using DecoyHost third = await DecoyHost.StartAsync(shared: first);
        await third.Catalog.RefreshAsync(default);
        foreach (string placement in placements)
        {
            Assert.Equal(2, third.Catalog.Snapshot.EntriesOf(placement).Length);
        }
        Assert.Equal(24, third.Catalog.Snapshot.Entries.Length);
    }
}
