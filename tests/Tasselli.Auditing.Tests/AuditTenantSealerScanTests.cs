using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The checkpoint scan of the tenant databases: its pages, its failures and a
// clock that was set back.
public sealed class AuditTenantSealerScanTests
{
    private readonly ForeignChainLog _log = new();

    [Fact]
    public async Task QuietChainsAreSignedPageByPageBehindRefusedAndForeignOnes()
    {
        await using TenantDatabases tenants = await QuietAsync(1, 7);
        await using (
            AuditTestContext context = tenants.Tenant(1).CreateDbContext()
        )
        {
            string forged = new('0', 64);
            await context
                .Set<AuditChainHeadRecord>()
                .Where(head =>
                    head.ChainId == "Records:s1.c-x0"
                    || head.ChainId == "Records:s1.c-x1"
                )
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(head => head.ChainHash, forged)
                );
            // Heads of another database's chains, sorted before the own ones.
            for (int index = 0; index < 3; index++)
            {
                context.Add(
                    new AuditChainHeadRecord
                    {
                        ChainId = "Records:s0.c-x" + index,
                        ChainHash = forged,
                        Sequence = 1,
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        using AuditTenantSealer sealer = Sealer(tenants);

        // The clock never moves, so every pass belongs to one scan; the
        // account database is passed once.
        int passes = 0;
        while (await RunDuePassesAsync(sealer) > 0)
        {
            Assert.True(++passes < 20);
        }

        Assert.Equal(
            [
                "Records:s0.c-x0",
                "Records:s0.c-x1",
                "Records:s0.c-x2",
                "Records:s1.c-x0",
                "Records:s1.c-x1",
            ],
            (await UnsignedAsync(tenants, 1)).Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task ADatabaseWithManyPagesLeavesTheOthersTheirTurn()
    {
        await using TenantDatabases tenants = await QuietAsync(2, 7);
        using AuditTenantSealer sealer = Sealer(tenants, parallelism: 1);

        // The account database, then one page of each tenant database.
        for (int pass = 0; pass < 3; pass++)
        {
            Assert.Equal(1, await RunDuePassesAsync(sealer));
            tenants.Advance(TimeSpan.FromTicks(1));
        }
        Assert.Equal(5, (await UnsignedAsync(tenants, 1)).Count);
        Assert.Equal(5, (await UnsignedAsync(tenants, 2)).Count);

        for (int pass = 0; pass < 6; pass++)
        {
            Assert.Equal(1, await RunDuePassesAsync(sealer));
            tenants.Advance(TimeSpan.FromTicks(1));
        }
        Assert.Empty(await UnsignedAsync(tenants, 1));
        Assert.Empty(await UnsignedAsync(tenants, 2));
    }

    [Fact]
    public async Task AFailedScanBacksOffAndForeignChainsAreCountedOncePerInterval()
    {
        await using TenantDatabases tenants = await QuietAsync(1, 1);
        await tenants.WriteAsync(1, "s2.c-acme");
        var signer = new FailingSigner(tenants.Signer) { Fails = true };
        using AuditTenantSealer sealer = Sealer(tenants, signer: signer);
        TenantDatabase database = tenants.Databases[0];
        var options = new AuditTenantSealerOptions();

        // Failed at 0, 1 and 3 poll intervals: the delay doubles.
        foreach (bool fails in new[] { true, true, false, true, false })
        {
            if (fails)
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    sealer.SealDatabaseAsync(database)
                );
            }
            else
            {
                Assert.Equal(0, await sealer.SealDatabaseAsync(database));
            }
            tenants.Advance(options.PollInterval);
        }
        Assert.Equal(3, signer.Calls);
        Assert.Equal(1, _log.Foreign);

        signer.Fails = false;
        tenants.Advance(options.CheckpointScanInterval);
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        Assert.Empty(await UnsignedAsync(tenants, 1));
        Assert.Equal(2, _log.Foreign);
    }

    [Fact]
    public async Task AScanRunsAgainAfterTheClockWasSetBack()
    {
        await using TenantDatabases tenants = await QuietAsync(1, 1);
        using AuditTenantSealer sealer = Sealer(tenants);
        TenantDatabase database = tenants.Databases[0];
        await sealer.SealDatabaseAsync(database);
        Assert.Empty(await UnsignedAsync(tenants, 1));

        await QuietChainAsync(tenants, 1, "s1.c-late");
        await sealer.SealDatabaseAsync(database);
        Assert.Single(await UnsignedAsync(tenants, 1));

        tenants.Advance(TimeSpan.FromDays(-1));
        await sealer.SealDatabaseAsync(database);
        Assert.Empty(await UnsignedAsync(tenants, 1));
    }

    private AuditTenantSealer Sealer(
        TenantDatabases tenants,
        int parallelism = 4,
        IAuditCheckpointSigner? signer = null
    ) =>
        new(
            tenants.Router,
            [],
            [],
            Options.Create(
                new AuditTenantSealerOptions
                {
                    PrefixedPartitionsOnly = true,
                    ChainsPerPass = 2,
                    Parallelism = parallelism,
                }
            ),
            signer ?? tenants.Signer,
            [],
            tenants.Clock,
            _log
        );

    private static async Task<int> RunDuePassesAsync(AuditTenantSealer sealer)
    {
        IReadOnlyList<Task> passes = await sealer.Passes.StartDueAsync(default);
        await Task.WhenAll(passes);
        return passes.Count;
    }

    // Databases whose own chains are sealed and never signed.
    private static async Task<TenantDatabases> QuietAsync(
        int databases,
        int chains
    )
    {
        TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            databases
        );
        for (short database = 1; database <= databases; database++)
        {
            for (int chain = 0; chain < chains; chain++)
            {
                await QuietChainAsync(
                    tenants,
                    database,
                    $"s{database}.c-x{chain}"
                );
            }
        }
        return tenants;
    }

    private static async Task QuietChainAsync(
        TenantDatabases tenants,
        short database,
        string partition
    )
    {
        AuditFixture fixture = tenants.Tenant(database);
        await tenants.WriteAsync(database, partition);
        Assert.Equal(
            1,
            await new AuditChainSealer(
                fixture.Settings,
                null,
                [],
                fixture.Clock
            ).SealAsync(
                fixture.Source,
                "Records:" + partition,
                "sealer-a",
                default
            )
        );
    }

    private static Task<IReadOnlyList<string>> UnsignedAsync(
        TenantDatabases tenants,
        short database
    ) =>
        tenants
            .Tenant(database)
            .Source.ListUncheckpointedChainsAsync(100, default);

    private sealed class FailingSigner(IAuditCheckpointSigner inner)
        : IAuditCheckpointSigner
    {
        public bool Fails { get; set; }

        public int Calls { get; private set; }

        public string KeyId => inner.KeyId;

        public string Algorithm => inner.Algorithm;

        public ImmutableArray<AuditPublicKey> PublicKeys => inner.PublicKeys;

        public string? SigningKeyId(DateTimeOffset at) =>
            inner.SigningKeyId(at);

        public ValueTask<byte[]> SignAsync(
            ReadOnlyMemory<byte> payload,
            CancellationToken cancellationToken
        ) => SignAsync(KeyId, payload, cancellationToken);

        public ValueTask<byte[]> SignAsync(
            string keyId,
            ReadOnlyMemory<byte> payload,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return Fails
                ? throw new InvalidOperationException("Signer down.")
                : inner.SignAsync(keyId, payload, cancellationToken);
        }
    }

    // Counts the warnings about chains that name another database.
    private sealed class ForeignChainLog : ILogger<AuditTenantSealer>
    {
        private int _foreign;

        public int Foreign => Volatile.Read(ref _foreign);

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            if (
                formatter(state, exception)
                    .Contains("does not name it", StringComparison.Ordinal)
            )
            {
                Interlocked.Increment(ref _foreign);
            }
        }
    }
}
