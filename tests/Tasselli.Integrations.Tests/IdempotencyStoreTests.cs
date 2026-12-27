using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Idempotency;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Idempotency;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class IdempotencyStoreTests
{
    private static readonly TimeSpan Lease = TimeSpan.FromMinutes(5);
    private static readonly byte[] Response = "recorded"u8.ToArray();

    [Fact]
    public Task ACompletedRequestAnswersItsResponse() => CompleteAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerACompletedRequestAnswersItsResponse() =>
        CompleteAsync(true);

    [Fact]
    public Task ALiveLeaseIsInProgressAndAReleaseRunsAgain() =>
        ReleaseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerALiveLeaseIsInProgressAndAReleaseRunsAgain() =>
        ReleaseAsync(true);

    [Fact]
    public Task AnEndedLeaseIsTakenOverAndTheLateCompleteChangesNothing() =>
        TakeOverAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnEndedLeaseIsTakenOverAndTheLateCompleteChangesNothing() =>
        TakeOverAsync(true);

    [Fact]
    public Task AnotherRequestWithTheKeyIsAMismatchUntilTheWindowEnds() =>
        MismatchAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnotherRequestWithTheKeyIsAMismatchUntilTheWindowEnds() =>
        MismatchAsync(true);

    [Fact]
    public Task ConcurrentClaimsGiveOneLease() => ConcurrentAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerConcurrentClaimsGiveOneLease() => ConcurrentAsync(true);

    [Fact]
    public Task ConcurrentClaimsOfAnEndedLeaseGiveOneLease() =>
        ConcurrentTakeOverAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerConcurrentClaimsOfAnEndedLeaseGiveOneLease() =>
        ConcurrentTakeOverAsync(true);

    [Fact]
    public Task ThePurgeRemovesExpiredRowsOnly() => PurgeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerThePurgeRemovesExpiredRowsOnly() => PurgeAsync(true);

    [Fact]
    public Task TheErasureDeletesTheRowsOfThePersonInEveryDatabase() =>
        ErasureAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheErasureDeletesTheRowsOfThePersonInEveryDatabase() =>
        ErasureAsync(true);

    [Fact]
    public Task TheLargestResponseAndTheLongestTextsFit() =>
        LongestAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheLargestResponseAndTheLongestTextsFit() =>
        LongestAsync(true);

    [Fact]
    public Task ATenantHasItsRowsInItsDatabase() => TenantAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerATenantHasItsRowsInItsDatabase() => TenantAsync(true);

    [Fact]
    public async Task AResponseDoesNotOpenInTheRowOfAnotherCaller()
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync();
        IdempotencyRequest victim = Request("victim");
        IdempotencyRequest thief = Request("thief");
        await CompletedAsync(fixture, victim, Response);
        await CompletedAsync(fixture, thief, "own"u8.ToArray());
        byte[] stored = (await fixture.RowsAsync())
            .Single(row => row.KeyHash == victim.KeyHash)
            .ProtectedResponse!;
        Assert.DoesNotContain(
            "recorded",
            Encoding.UTF8.GetString(stored),
            StringComparison.Ordinal
        );
        await using (IdempotencyContext context = fixture.Context())
        {
            await context
                .Set<IdempotencyRecord>()
                .Where(row => row.KeyHash == thief.KeyHash)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ProtectedResponse, stored)
                );
        }

        IdempotencyClaim claim = await fixture.Store.ClaimAsync(
            thief,
            Lease,
            default
        );

        // Done, and nothing to show for it.
        Assert.Equal(IdempotencyOutcome.Completed, claim.Outcome);
        Assert.Null(claim.Response);
    }

    [Fact]
    public async Task ALostKeyRingLeavesTheRequestDoneAndASilentOneThrows()
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync();
        IdempotencyRequest request = Request("a");
        await CompletedAsync(fixture, request, Response);

        fixture.Protector.Failure = new CryptographicException("lost");
        IdempotencyClaim claim = await fixture.Store.ClaimAsync(
            request,
            Lease,
            default
        );
        Assert.Equal(IdempotencyOutcome.Completed, claim.Outcome);
        Assert.Null(claim.Response);

        fixture.Protector.Failure = new IOException("down");
        await Assert.ThrowsAsync<IOException>(() =>
            fixture.Store.ClaimAsync(request, Lease, default)
        );

        // A response that cannot be protected does not lose the record.
        IdempotencyRequest other = Request("b");
        await CompletedAsync(fixture, other, Response);
        fixture.Protector.Failure = null;
        claim = await fixture.Store.ClaimAsync(other, Lease, default);
        Assert.Equal(IdempotencyOutcome.Completed, claim.Outcome);
        Assert.Null(claim.Response);
        Assert.Equal(
            Response,
            (await fixture.Store.ClaimAsync(request, Lease, default)).Response
        );
    }

    [Fact]
    public Task AClaimWhoseAnswerWasLostIsHeldByItsCaller() =>
        LostAnswerAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAClaimWhoseAnswerWasLostIsHeldByItsCaller() =>
        LostAnswerAsync(true);

    [Fact]
    public async Task ACompleteThatChangesNothingIsLogged()
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync();
        IdempotencyRequest request = Request("a");
        await CompletedAsync(fixture, request, Response);
        Assert.Empty(fixture.Log.Lines);
        await fixture.Store.CompleteAsync(
            request,
            Guid.NewGuid(),
            Response,
            fixture.Clock.GetUtcNow().AddHours(1),
            default
        );
        string line = Assert.Single(fixture.Log.Lines);
        Assert.StartsWith("Warning ", line, StringComparison.Ordinal);
        Assert.Contains("orders.create", line, StringComparison.Ordinal);
        Assert.DoesNotContain(request.KeyHash, line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnUnknownTenantIsRefused()
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(databases: 2);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Store.ClaimAsync(
                Request("a") with
                {
                    TenantId = "nobody",
                },
                Lease,
                default
            )
        );
    }

    [Fact]
    public async Task ThePurgePassesEveryDatabase()
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(databases: 3);
        foreach (string? tenant in new[] { null, "t1", "t2" })
        {
            await CompletedAsync(
                fixture,
                Request("a") with
                {
                    TenantId = tenant,
                },
                null
            );
        }
        fixture.Clock.Advance(TimeSpan.FromDays(1));
        using var purge = new IdempotencyPurge(
            fixture.Router,
            fixture.Store,
            fixture.Clock,
            NullLogger<IdempotencyPurge>.Instance
        );
        await Task.WhenAll(await purge.Passes.StartDueAsync(default));
        for (short index = 0; index < 3; index++)
        {
            Assert.Empty(await fixture.RowsAsync(index));
        }
        Assert.Equal(new short[] { 0, 1, 2 }, fixture.Router.Runs.Order());
    }

    // A pass that leaves expired rows behind is followed at once, not after an
    // hour.
    [Fact]
    public async Task APurgeWithMoreRowsThanAPassTakesRunsAgainAtOnce()
    {
        const int rows = 1001;
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync();
        for (int index = 0; index < rows; index++)
        {
            await fixture.Store.ClaimAsync(
                Request("row-" + index),
                Lease,
                default
            );
        }
        fixture.Clock.Advance(TimeSpan.FromDays(2));
        using var purge = new IdempotencyPurge(
            fixture.Router,
            fixture.Store,
            fixture.Clock,
            NullLogger<IdempotencyPurge>.Instance
        )
        {
            Pages = 1,
        };

        await Task.WhenAll(await purge.Passes.StartDueAsync(default));
        Assert.Single(await fixture.RowsAsync());
        await Task.WhenAll(await purge.Passes.StartDueAsync(default));
        Assert.Empty(await fixture.RowsAsync());
        // Nothing waits any more: the next pass is an hour away.
        Assert.Empty(await purge.Passes.StartDueAsync(default));
    }

    [Fact]
    public async Task AFailedDatabaseOfAnErasureIsReportedAndTheNextOneRuns()
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(databases: 3);
        await CompletedAsync(
            fixture,
            Request("a", "ada") with
            {
                TenantId = "t2",
            },
            Response
        );
        fixture.Router.Broken.Add(1);
        ImmutableArray<SubjectErasureStoreReport> reports = await Erasure(
                fixture
            )
            .EraseAsync(Scope(fixture, "ada"), default);
        Assert.Equal(
            [
                SubjectErasureOutcome.Done,
                SubjectErasureOutcome.Failed,
                SubjectErasureOutcome.Done,
            ],
            reports.Select(report => report.Outcome)
        );
        Assert.Equal(1, reports[2].Deleted);
        Assert.Empty(await fixture.RowsAsync(2));
    }

    [Fact]
    public void TheTableHasAnAsciiKeyAndNoFilterCheckOrForeignKey()
    {
        using var context = new IdempotencyContext(
            new DbContextOptionsBuilder<IdempotencyContext>()
                .UseSqlServer("Server=unused;Database=unused")
                .Options
        );
        IEntityType type = Assert.Single(
            context.GetService<IDesignTimeModel>().Model.GetEntityTypes()
        );
        Assert.Equal("idempotency_requests", type.GetTableName());
        Assert.Empty(type.GetCheckConstraints());
        Assert.Empty(type.GetForeignKeys());
        Assert.All(type.GetIndexes(), index => Assert.Null(index.GetFilter()));
        string script = context.Database.GenerateCreateScript();
        Assert.Contains(
            "[KeyHash] varchar(64) NOT NULL",
            script,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("WHERE", script, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, true, null)]
    [InlineData(false, true, "IBinarySecretProtector")]
    [InlineData(true, false, "ApplyTasselliIdempotency")]
    public async Task TheStartChecksTheProtectorAndTheModel(
        bool protector,
        bool mapped,
        string? message
    )
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-idempotency-" + Guid.NewGuid().ToString("N") + ".db"
        );
        if (mapped)
        {
            builder.Services.AddDbContextFactory<IdempotencyContext>(options =>
                options.UseSqlite("Data Source=" + path + ";Pooling=False")
            );
            builder.Services.AddTasselliIdempotencyStore<IdempotencyContext>();
        }
        else
        {
            builder.Services.AddDbContextFactory<EmptyContext>(options =>
                options.UseSqlite("Data Source=" + path + ";Pooling=False")
            );
            builder.Services.AddTasselliIdempotencyStore<EmptyContext>();
        }
        if (protector)
        {
            builder.Services.AddSingleton<IBinarySecretProtector>(
                new SwitchProtector()
            );
        }
        using IHost host = builder.Build();
        if (message is null)
        {
            Assert.IsType<EfIdempotencyStore>(
                host.Services.GetRequiredService<IIdempotencyStore>()
            );
            Assert.Single(
                host.Services.GetServices<ISubjectErasureStore>(),
                store => store is IdempotencyErasure
            );
            await host.StartAsync();
            await host.StopAsync();
        }
        else
        {
            Assert.Contains(
                message,
                (
                    await Assert.ThrowsAnyAsync<Exception>(() =>
                        host.StartAsync()
                    )
                ).Message,
                StringComparison.Ordinal
            );
        }
        File.Delete(path);
    }

    // The insert, then the take over of its ended lease.
    private static async Task LostAnswerAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        IdempotencyRequest request = Request("a");
        for (int round = 0; round < 2; round++)
        {
            var lost = new LostAnswers();
            fixture.Interceptor = lost;
            IdempotencyClaim claim = await fixture.Store.ClaimAsync(
                request,
                Lease,
                default
            );
            Assert.True(lost.Left < 1);
            Assert.Equal(IdempotencyOutcome.Claimed, claim.Outcome);
            Assert.Equal(
                claim.LeaseToken,
                Assert.Single(await fixture.RowsAsync()).LeaseToken
            );
            fixture.Clock.Advance(Lease);
        }
    }

    private static async Task CompleteAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        IdempotencyRequest request = Request("a", "ada");
        IdempotencyClaim claim = await fixture.Store.ClaimAsync(
            request,
            Lease,
            default
        );
        Assert.Equal(IdempotencyOutcome.Claimed, claim.Outcome);
        IdempotencyRecord row = Assert.Single(await fixture.RowsAsync());
        Assert.Equal(IdempotencyState.Processing, row.State);
        Assert.Equal("ada", row.SubjectKey);
        Assert.Null(row.TenantId);

        await fixture.Store.CompleteAsync(
            request,
            claim.LeaseToken,
            Response,
            fixture.Clock.GetUtcNow().AddHours(1),
            default
        );
        // A late release leaves it.
        await fixture.Store.ReleaseAsync(request, claim.LeaseToken, default);
        fixture.Clock.Advance(TimeSpan.FromMinutes(59));
        claim = await fixture.NewStore().ClaimAsync(request, Lease, default);
        Assert.Equal(IdempotencyOutcome.Completed, claim.Outcome);
        Assert.Equal(Response, claim.Response);

        // The window ends: the key runs again, and the old response is gone.
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        claim = await fixture.Store.ClaimAsync(request, Lease, default);
        Assert.Equal(IdempotencyOutcome.Claimed, claim.Outcome);
        row = Assert.Single(await fixture.RowsAsync());
        Assert.Equal(IdempotencyState.Processing, row.State);
        Assert.Null(row.ProtectedResponse);
    }

    private static async Task ReleaseAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        IdempotencyRequest request = Request("a");
        IdempotencyClaim claim = await fixture.Store.ClaimAsync(
            request,
            Lease,
            default
        );
        fixture.Clock.Advance(Lease - TimeSpan.FromSeconds(1));
        Assert.Equal(
            IdempotencyOutcome.InProgress,
            (await fixture.Store.ClaimAsync(request, Lease, default)).Outcome
        );
        await fixture.Store.ReleaseAsync(request, Guid.NewGuid(), default);
        Assert.Single(await fixture.RowsAsync());
        await fixture.Store.ReleaseAsync(request, claim.LeaseToken, default);
        Assert.Empty(await fixture.RowsAsync());
        Assert.Equal(
            IdempotencyOutcome.Claimed,
            (await fixture.Store.ClaimAsync(request, Lease, default)).Outcome
        );
    }

    private static async Task TakeOverAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        IdempotencyRequest request = Request("a");
        IdempotencyClaim first = await fixture.Store.ClaimAsync(
            request,
            Lease,
            default
        );
        fixture.Clock.Advance(Lease);
        IdempotencyClaim second = await fixture.Store.ClaimAsync(
            request,
            Lease,
            default
        );
        Assert.Equal(IdempotencyOutcome.Claimed, second.Outcome);
        Assert.NotEqual(first.LeaseToken, second.LeaseToken);
        await fixture.Store.CompleteAsync(
            request,
            first.LeaseToken,
            Response,
            fixture.Clock.GetUtcNow().AddHours(1),
            default
        );
        await fixture.Store.ReleaseAsync(request, first.LeaseToken, default);
        IdempotencyRecord row = Assert.Single(await fixture.RowsAsync());
        Assert.Equal(IdempotencyState.Processing, row.State);
        Assert.Equal(second.LeaseToken, row.LeaseToken);
        Assert.Null(row.ProtectedResponse);
    }

    private static async Task MismatchAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        IdempotencyRequest request = Request("a");
        IdempotencyRequest other = request with { Fingerprint = Hash("other") };
        IdempotencyClaim claim = await fixture.Store.ClaimAsync(
            request,
            Lease,
            default
        );
        Assert.Equal(
            IdempotencyOutcome.Mismatch,
            (await fixture.Store.ClaimAsync(other, Lease, default)).Outcome
        );
        // The first one may have changed something before its process died.
        fixture.Clock.Advance(Lease);
        Assert.Equal(
            IdempotencyOutcome.Mismatch,
            (await fixture.Store.ClaimAsync(other, Lease, default)).Outcome
        );
        await fixture.Store.CompleteAsync(
            request,
            claim.LeaseToken,
            Response,
            fixture.Clock.GetUtcNow().AddHours(1),
            default
        );
        Assert.Equal(
            IdempotencyOutcome.Mismatch,
            (await fixture.Store.ClaimAsync(other, Lease, default)).Outcome
        );
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(
            IdempotencyOutcome.Claimed,
            (await fixture.Store.ClaimAsync(other, Lease, default)).Outcome
        );
        Assert.Equal(
            other.Fingerprint,
            Assert.Single(await fixture.RowsAsync()).Fingerprint
        );
    }

    private static async Task ConcurrentAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        await RaceAsync(fixture, Request("race"));
    }

    private static async Task ConcurrentTakeOverAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        IdempotencyRequest request = Request("race");
        await fixture.Store.ClaimAsync(request, Lease, default);
        fixture.Clock.Advance(Lease);
        await RaceAsync(fixture, request);
    }

    private static async Task RaceAsync(
        IdempotencyFixture fixture,
        IdempotencyRequest request
    )
    {
        IdempotencyClaim[] claims = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(() =>
                        fixture.NewStore().ClaimAsync(request, Lease, default)
                    )
                )
        );
        IdempotencyClaim winner = Assert.Single(claims, claim =>
            claim.Outcome == IdempotencyOutcome.Claimed
        );
        Assert.Equal(
            7,
            claims.Count(claim =>
                claim.Outcome == IdempotencyOutcome.InProgress
            )
        );
        Assert.Equal(
            winner.LeaseToken,
            Assert.Single(await fixture.RowsAsync()).LeaseToken
        );
    }

    private static async Task PurgeAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        await CompletedAsync(fixture, Request("short"), Response);
        await CompletedAsync(
            fixture,
            Request("long"),
            Response,
            TimeSpan.FromDays(3)
        );
        await fixture.Store.ClaimAsync(Request("dead"), Lease, default);
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(
            (1, false),
            await fixture.Store.PurgeAsync(new(0), 10, default)
        );
        // A day after its lease nobody comes back for it.
        fixture.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(
            (1, false),
            await fixture.Store.PurgeAsync(new(0), 10, default)
        );
        Assert.Equal(
            Request("long").KeyHash,
            Assert.Single(await fixture.RowsAsync()).KeyHash
        );
    }

    private static async Task ErasureAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server, databases: 2);
        foreach (string? tenant in new[] { null, "t1" })
        {
            await CompletedAsync(
                fixture,
                Request("a", "ada") with
                {
                    TenantId = tenant,
                },
                Response
            );
            await CompletedAsync(
                fixture,
                Request("b", "bob") with
                {
                    TenantId = tenant,
                },
                Response
            );
        }
        // Still running: its late complete finds nothing.
        IdempotencyRequest running = Request("c", "ada");
        IdempotencyClaim claim = await fixture.Store.ClaimAsync(
            running,
            Lease,
            default
        );
        IdempotencyErasure erasure = Erasure(fixture);

        ImmutableArray<SubjectErasureStoreReport> probe =
            await erasure.EraseAsync(
                Scope(fixture, "ada") with
                {
                    Probe = true,
                },
                default
            );
        Assert.All(probe, report => Assert.Equal(0, report.Deleted));
        Assert.Equal(3, (await fixture.RowsAsync()).Length);

        ImmutableArray<SubjectErasureStoreReport> reports =
            await erasure.EraseAsync(Scope(fixture, "ada"), default);
        Assert.Equal(
            [("idempotency_requests:0", 2), ("idempotency_requests:1", 1)],
            reports.Select(report => (report.Store, report.Deleted))
        );
        await fixture.Store.CompleteAsync(
            running,
            claim.LeaseToken,
            Response,
            fixture.Clock.GetUtcNow().AddHours(1),
            default
        );
        for (short index = 0; index < 2; index++)
        {
            Assert.Equal(
                "bob",
                Assert.Single(await fixture.RowsAsync(index)).SubjectKey
            );
        }
        // The second pass finds a request that began in between.
        Assert.Equal(SubjectErasureStage.Notifications, erasure.Stage);
    }

    private static async Task LongestAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server);
        byte[] response = new byte[IIdempotencyStore.MaximumResponseBytes];
        Array.Fill(response, (byte)'x');
        IdempotencyRequest request = new(
            Hash("a"),
            Hash("b"),
            new string('o', 64)
        )
        {
            TenantId = new string('\u00e0', 128),
            SubjectKey = Hash("c"),
        };
        await CompletedAsync(fixture, request, response);
        Assert.Equal(
            response,
            (await fixture.Store.ClaimAsync(request, Lease, default)).Response
        );
        Assert.Equal(
            request.TenantId,
            Assert.Single(await fixture.RowsAsync()).TenantId
        );
    }

    private static async Task TenantAsync(bool server)
    {
        await using IdempotencyFixture fixture =
            await IdempotencyFixture.CreateAsync(server, databases: 2);
        IdempotencyRequest request = Request("a") with { TenantId = "t1" };
        await fixture.Router.RunAsync(
            new TenantDatabase(1),
            async (_, _) =>
            {
                await CompletedAsync(fixture, request, Response);
                return true;
            },
            default
        );
        Assert.Empty(await fixture.RowsAsync());
        Assert.Equal("t1", Assert.Single(await fixture.RowsAsync(1)).TenantId);
        Assert.Equal(
            IdempotencyOutcome.Completed,
            (await fixture.Store.ClaimAsync(request, Lease, default)).Outcome
        );
    }

    private static async Task CompletedAsync(
        IdempotencyFixture fixture,
        IdempotencyRequest request,
        byte[]? response,
        TimeSpan? window = null
    )
    {
        IdempotencyClaim claim = await fixture.Store.ClaimAsync(
            request,
            Lease,
            default
        );
        Assert.Equal(IdempotencyOutcome.Claimed, claim.Outcome);
        await fixture.Store.CompleteAsync(
            request,
            claim.LeaseToken,
            response,
            fixture.Clock.GetUtcNow() + (window ?? TimeSpan.FromHours(1)),
            default
        );
    }

    private static IdempotencyErasure Erasure(IdempotencyFixture fixture) =>
        new(
            fixture.Router,
            fixture.Store,
            NullLogger<IdempotencyErasure>.Instance
        );

    private static SubjectErasureScope Scope(
        IdempotencyFixture fixture,
        string key
    ) => new(Guid.NewGuid(), "test", "user", key, fixture.Clock.GetUtcNow());

    private static IdempotencyRequest Request(
        string name,
        string? subject = null
    ) =>
        new(Hash(name), Hash("print:" + name), "orders.create")
        {
            SubjectKey = subject,
        };

    private static string Hash(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private sealed class EmptyContext(DbContextOptions<EmptyContext> options)
        : DbContext(options);
}
