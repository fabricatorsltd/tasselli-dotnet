using System.Collections.Immutable;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The checkpoint scan of the tenant databases: its pages, its failures and a
// clock that was set back.
[Collection("Audit tenant sealer")]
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

    [Fact]
    public async Task AFailedChainHoldsUpNothingElseOfItsDatabase()
    {
        await using TenantDatabases tenants = await QuietAsync(1, 2);
        AuditFixture database = tenants.Tenant(1);
        // More entries for a chain whose head is gone, so it always fails.
        await tenants.WriteAsync(1, "s1.c-x0");
        await using (AuditTestContext context = database.CreateDbContext())
        {
            await context
                .Set<AuditChainHeadRecord>()
                .Where(head => head.ChainId == "Records:s1.c-x0")
                .ExecuteDeleteAsync();
            context.Add(
                new AuditPendingRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = "Records:s1.c-x1",
                }
            );
            await context.SaveChangesAsync();
        }
        tenants.Advance(TimeSpan.FromSeconds(1));
        await tenants.WriteAsync(1, "s1.c-new");
        var log = new WarningLogger<AuditTenantSealer>();
        using AuditTenantSealer sealer = Sealer(tenants, logger: log);

        await Assert.ThrowsAnyAsync<Exception>(() =>
            sealer.SealDatabaseAsync(tenants.Databases[0])
        );
        Assert.Contains(log.Errors, line =>
            line.Contains("Records:s1.c-x0", StringComparison.Ordinal)
            && line.Contains("restore the head row", StringComparison.Ordinal)
        );
        // Sealed before: x0 and x1. Now: new, and x1 has its checkpoint.
        Assert.Equal(3, await tenants.SealedAsync(1));
        Assert.Empty(await UnsignedAsync(tenants, 1));

        // The hosted pass still runs the maintenance once it is due.
        tenants.Advance(TimeSpan.FromHours(3));
        await RunDuePassesAsync(sealer);
        await using AuditTestContext left = database.CreateDbContext();
        Assert.Equal(
            "Records:s1.c-x0",
            (await left.Set<AuditPendingRecord>().SingleAsync()).ChainId
        );
    }

    // An own chain, and a legacy one, whose head is also read to know whether
    // the chain is closed.
    [Theory]
    [InlineData("s1.c-x0")]
    [InlineData("aaa")]
    public async Task AHeadThatCannotBeReadHoldsUpNothingElseOfItsDatabase(
        string partition
    )
    {
        string broken = "Records:" + partition;
        await using TenantDatabases tenants = await QuietAsync(1, 2);
        await QuietChainAsync(tenants, 1, "aaa");
        await tenants.WriteAsync(1, partition);
        tenants.Advance(TimeSpan.FromSeconds(1));
        await tenants.WriteAsync(1, "s1.c-new");
        AuditFixture database = tenants.Tenant(1);
        await using (AuditTestContext context = database.CreateDbContext())
        {
            context.Add(
                new AuditPendingRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = "Records:s1.c-x1",
                }
            );
            await context.SaveChangesAsync();
        }
        var log = new WarningLogger<AuditTenantSealer>();
        using AuditTenantSealer sealer = Sealer(
            tenants,
            router: new UnreadableHead(tenants.Router, broken),
            logger: log
        );

        // The scan needs more than one page, and a failed pass pauses.
        for (int pass = 0; pass < 4; pass++)
        {
            await RunDuePassesAsync(sealer);
            tenants.Advance(TimeSpan.FromMinutes(1));
        }
        // Sealed before: x0, x1 and aaa. Now: new.
        Assert.Equal(4, await tenants.SealedAsync(1));
        Assert.DoesNotContain(await UnsignedAsync(tenants, 1), chain =>
            chain != broken && chain != "Records:aaa"
        );

        tenants.Advance(TimeSpan.FromHours(3));
        await RunDuePassesAsync(sealer);
        await using AuditTestContext left = database.CreateDbContext();
        Assert.Equal(
            broken,
            (await left.Set<AuditPendingRecord>().SingleAsync()).ChainId
        );
        Assert.Contains(log.Errors, line =>
            line.Contains(
                broken + " of tenant database 1 ",
                StringComparison.Ordinal
            )
        );
        Assert.DoesNotContain(log.Errors, line =>
            line.Contains("v-secret", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task ALegacyChainThatCannotBeClosedDoesNotHoldUpTheOthers()
    {
        await using TenantDatabases tenants = await QuietAsync(1, 0);
        await QuietChainAsync(tenants, 1, "aaa");
        await QuietChainAsync(tenants, 1, "bbb");
        tenants.Advance(TimeSpan.FromHours(2));
        var signer = new FailingSigner(tenants.Signer)
        {
            // The chains are closed in the order of their names.
            FailsAt = 1,
        };
        using AuditTenantSealer sealer = Sealer(tenants, signer: signer);

        // The scan skips the two chains on its first page; they are closed
        // after its last one.
        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[0]));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            sealer.SealDatabaseAsync(tenants.Databases[0])
        );

        Assert.Null(await tenants.HeadOwnerAsync(1, "Records:aaa"));
        Assert.Equal(
            "tasselli:closed:s1",
            await tenants.HeadOwnerAsync(1, "Records:bbb")
        );
    }

    private AuditTenantSealer Sealer(
        TenantDatabases tenants,
        int parallelism = 4,
        IAuditCheckpointSigner? signer = null,
        ITenantDatabaseRouter? router = null,
        ILogger<AuditTenantSealer>? logger = null
    ) =>
        new(
            router ?? tenants.Router,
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
            logger ?? _log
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

        public int FailsAt { get; init; }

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
            return Fails || Calls == FailsAt
                ? throw new InvalidOperationException("Signer down.")
                : inner.SignAsync(keyId, payload, cancellationToken);
        }
    }

    // Opens contexts on which every statement about the head of one chain
    // fails.
    private sealed class UnreadableHead(
        ITenantDatabaseRouter inner,
        string chainId
    ) : DbCommandInterceptor, ITenantDatabaseRouter
    {
        public TenantDatabase AccountDatabase => inner.AccountDatabase;

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => inner.ForScopeAsync(scope, cancellationToken);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) => inner.ForIndexAsync(index, cancellationToken);

        public IAsyncEnumerable<TenantDatabase> AllAsync(
            CancellationToken cancellationToken
        ) => inner.AllAsync(cancellationToken);

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => inner.IndexOfAsync(context, cancellationToken);

        public async ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        )
        {
            DbContext context = await inner.OpenAsync(
                database,
                access,
                cancellationToken
            );
            if (context is not AuditTestContext)
            {
                return context;
            }
            await using (context)
            {
                var options =
                    (DbContextOptions<AuditTestContext>)
                        context.GetService<IDbContextOptions>();
                return new AuditTestContext(
                    new DbContextOptionsBuilder<AuditTestContext>(options)
                        .AddInterceptors(this)
                        .Options
                );
            }
        }

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Check(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Check(command);
            return ValueTask.FromResult(result);
        }

        private void Check(DbCommand command)
        {
            if (
                command.CommandText.Contains(
                    "audit_chain_heads",
                    StringComparison.Ordinal
                )
                && command
                    .Parameters.Cast<DbParameter>()
                    .Any(parameter => chainId.Equals(parameter.Value))
            )
            {
                throw new InvalidOperationException("v-secret");
            }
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
