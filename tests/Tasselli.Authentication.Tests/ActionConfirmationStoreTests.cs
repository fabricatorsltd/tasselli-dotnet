using System.Collections.Immutable;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class ActionConfirmationStoreTests
{
    private const string Action = "project.delete";

    private static readonly DateTimeOffset Start = new(
        2026,
        12,
        4,
        10,
        0,
        0,
        TimeSpan.Zero
    );

    private static readonly string Request = new('a', 64);
    private static readonly string State = new('b', 64);
    private static readonly ImmutableArray<ActionTarget> Targets =
    [
        new("project", "p-2"),
        new("project", "p-1"),
    ];

    [Fact]
    public Task SqliteAConfirmationIsIssuedVerifiedAndConsumedOnce() =>
        HappyPathAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAConfirmationIsIssuedVerifiedAndConsumedOnce() =>
        HappyPathAsync(postgres: true);

    [Fact]
    public Task SqliteConcurrentConsumesHaveExactlyOneWinner() =>
        ConcurrentAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentConsumesHaveExactlyOneWinner() =>
        ConcurrentAsync(postgres: true);

    [Fact]
    public Task SqliteARolledBackConsumeLeavesTheTicketUsable() =>
        RollbackAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARolledBackConsumeLeavesTheTicketUsable() =>
        RollbackAsync(postgres: true);

    [Fact]
    public Task SqliteAConsumeWithoutATransactionCommitsAndNotifies() =>
        OwnTransactionAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAConsumeWithoutATransactionCommitsAndNotifies() =>
        OwnTransactionAsync(postgres: true);

    [Fact]
    public Task SqlitePendingChangesAreRefused() =>
        PendingChangesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresPendingChangesAreRefused() =>
        PendingChangesAsync(postgres: true);

    [Fact]
    public Task SqliteALostRaceAnswersAlreadyCompletedOnlyForTheSameRequest() =>
        LostRaceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresALostRaceAnswersAlreadyCompletedOnlyForTheSameRequest() =>
        LostRaceAsync(postgres: true);

    [Fact]
    public Task SqliteAForeignSessionOrSubjectIsRejected() =>
        ForeignAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAForeignSessionOrSubjectIsRejected() =>
        ForeignAsync(postgres: true);

    [Fact]
    public Task SqliteExpiredChangedAndStaleTicketsAreRefused() =>
        RefusedAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresExpiredChangedAndStaleTicketsAreRefused() =>
        RefusedAsync(postgres: true);

    [Fact]
    public Task SqliteAttemptsLockAndCooldownSpanAReplacementChallenge() =>
        LockAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAttemptsLockAndCooldownSpanAReplacementChallenge() =>
        LockAsync(postgres: true);

    [Fact]
    public Task SqliteTheChallengeWindowCountsPerSubjectAndAction() =>
        WindowAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheChallengeWindowCountsPerSubjectAndAction() =>
        WindowAsync(postgres: true);

    [Fact]
    public Task SqliteThePurgeKeepsEveryRowALimitStillReads() =>
        PurgeAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresThePurgeKeepsEveryRowALimitStillReads() =>
        PurgeAsync(postgres: true);

    [Fact]
    public Task SqliteARevokedSessionOrNewSecurityVersionSpendsNothing() =>
        RevokedAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARevokedSessionOrNewSecurityVersionSpendsNothing() =>
        RevokedAsync(postgres: true);

    [Fact]
    public Task SqliteMigrationCreatesTheActionConfirmationTables() =>
        SchemaAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresMigrationCreatesTheActionConfirmationTables() =>
        SchemaAsync(postgres: true);

    [Fact]
    public async Task AConsumeWithoutIdentityTablesChecksOnlyTheTicket()
    {
        await using var f = new ActionConfirmationFixture(
            false,
            identity: false
        );
        await f.InitializeAsync();
        (_, ActionTicket ticket) = await f.VerifiedAsync();
        await using ActionConfirmationContext context = f.CreateDbContext();
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync();
        ActionConsumption consumed = await f.Store(context)
            .ConsumeAsync(f.Consume(ticket), Start.AddMinutes(1));
        await transaction.CommitAsync();
        Assert.Equal(ticket.Value[..22], consumed.ConfirmationId);
    }

    [Fact]
    public async Task ARetryAfterALostCommitAnswerIsTheOwnConsume()
    {
        await using var f = new ActionConfirmationFixture(false);
        await f.InitializeAsync();
        (_, ActionTicket ticket) = await f.VerifiedAsync();
        var lost = new LostCommit();
        var observer = new RecordingObserver();
        DbContextOptions<ActionConfirmationContext> options =
            new DbContextOptionsBuilder<ActionConfirmationContext>()
                .UseSqlite(
                    "Data Source="
                        + f.Path
                        + ";Pooling=False;Default Timeout=30",
                    sqlite =>
                        sqlite.ExecutionStrategy(
                            dependencies => new RetryingStrategy(dependencies)
                        )
                )
                .AddInterceptors(lost)
                .ReplaceService<
                    IModelCacheKeyFactory,
                    ActionConfirmationCacheKeyFactory
                >()
                .Options;
        await using (var context = new ActionConfirmationContext(options, true))
        {
            // The commit lands, its answer does not, and the strategy
            // retries: the effect has not run yet, so this is no 409.
            ActionConsumption consumed = await f.Store(context, observer)
                .ConsumeAsync(f.Consume(ticket), Start.AddMinutes(1));
            Assert.Equal(Start.AddMinutes(1), consumed.ConsumedAt);
        }
        Assert.True(lost.Fired);
        Assert.Single(observer.Codes, code =>
            code == "Authentication.ActionTicketConsumed"
        );
        Assert.Equal(
            1,
            await f.EventsAsync("Authentication.ActionTicketConsumed")
        );
        await Assert.ThrowsAsync<ActionAlreadyCompletedException>(() =>
            f.ConsumeAsync(ticket, Start.AddMinutes(1).AddSeconds(5))
        );
    }

    [Fact]
    public void OptionsAcceptTheirBoundsAndRefuseTheNextValue()
    {
        var tick = TimeSpan.FromTicks(1);
        Assert.True(new ActionConfirmationStoreOptions().IsValid());
        foreach (
            (
                Action<ActionConfirmationStoreOptions> configure,
                bool valid
            ) in new (Action<ActionConfirmationStoreOptions>, bool)[]
            {
                (o => o.ChallengeLifetime = TimeSpan.FromMinutes(1), true),
                (
                    o => o.ChallengeLifetime = TimeSpan.FromMinutes(1) - tick,
                    false
                ),
                (o => o.ChallengeLifetime = TimeSpan.FromMinutes(15), true),
                (
                    o => o.ChallengeLifetime = TimeSpan.FromMinutes(15) + tick,
                    false
                ),
                (o => o.TicketLifetime = TimeSpan.FromSeconds(30), true),
                (
                    o => o.TicketLifetime = TimeSpan.FromSeconds(30) - tick,
                    false
                ),
                (o => o.TicketLifetime = TimeSpan.FromMinutes(10), true),
                (
                    o => o.TicketLifetime = TimeSpan.FromMinutes(10) + tick,
                    false
                ),
                (o => o.MaximumAttempts = 1, true),
                (o => o.MaximumAttempts = 0, false),
                (o => o.MaximumAttempts = 10, true),
                (o => o.MaximumAttempts = 11, false),
                (o => o.ChallengesPerWindow = 1, true),
                (o => o.ChallengesPerWindow = 0, false),
                (o => o.ChallengesPerWindow = 200, true),
                (o => o.ChallengesPerWindow = 201, false),
                (o => o.ChallengeWindow = TimeSpan.FromMinutes(1), true),
                (
                    o => o.ChallengeWindow = TimeSpan.FromMinutes(1) - tick,
                    false
                ),
                (o => o.ChallengeWindow = TimeSpan.FromDays(1), true),
                (o => o.ChallengeWindow = TimeSpan.FromDays(1) + tick, false),
                (o => o.Cooldown = TimeSpan.FromMinutes(1), true),
                (o => o.Cooldown = TimeSpan.FromMinutes(1) - tick, false),
                (o => o.Cooldown = TimeSpan.FromDays(1), true),
                (o => o.Cooldown = TimeSpan.FromDays(1) + tick, false),
                (o => o.Retention = TimeSpan.FromHours(1), true),
                (o => o.Retention = TimeSpan.FromHours(1) - tick, false),
                (o => o.Retention = TimeSpan.FromDays(30), true),
                (o => o.Retention = TimeSpan.FromDays(30) + tick, false),
            }
        )
        {
            var options = new ActionConfirmationStoreOptions();
            configure(options);
            Assert.Equal(valid, options.IsValid());
        }
    }

    [Fact]
    public async Task APhraseMatchesAfterNormalizationAndOnlyWithItsCase()
    {
        await using var f = new ActionConfirmationFixture(false);
        await f.InitializeAsync();
        ActionChallenge folded = await f.ChallengeAsync(
            f.Ask() with
            {
                Phrase = "Billing API",
            }
        );
        Assert.True(folded.PhraseRequired);
        Assert.True(folded.PhraseMatches("  billing api "));
        Assert.True(folded.PhraseMatches("Billing API"));
        Assert.False(folded.PhraseMatches("Billing"));
        Assert.False(folded.PhraseMatches(null));
        Assert.False(folded.PhraseMatches("Billing API\uD800"));
        ActionChallenge exact = await f.ChallengeAsync(
            f.Ask() with
            {
                Phrase = "Billing API",
                PhraseCaseSensitive = true,
            }
        );
        Assert.True(exact.PhraseMatches("Billing API "));
        Assert.False(exact.PhraseMatches("billing api"));
        ActionChallenge none = await f.ChallengeAsync(f.Ask());
        Assert.False(none.PhraseRequired);
        Assert.True(none.PhraseMatches(null));
        Assert.False(none.PhraseMatches("anything"));
        await using ActionConfirmationContext context = f.CreateDbContext();
        ActionConfirmationRecord row = await context
            .Set<ActionConfirmationRecord>()
            .SingleAsync(value => value.Id == folded.Id);
        Assert.Equal(64, row.PhraseDigest.Length);
        Assert.DoesNotContain(
            "Billing",
            System.Text.Json.JsonSerializer.Serialize(row),
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Fact]
    public void RecordsAndOutcomesHideTheirValues()
    {
        var ticket = new ActionTicket("secret-ticket", Start);
        Assert.Equal("[action ticket]", ticket.ToString());
        Assert.Equal(
            "[action confirmation record]",
            new ActionConfirmationRecord { SecretDigest = "x" }.ToString()
        );
        Assert.Equal(
            "[authentication audit action record]",
            new AuthenticationAuditActionRecord().ToString()
        );
        Assert.DoesNotContain(
            "ticket-text",
            new ActionConsumeRequest(
                "ticket-text",
                new("cloud", TestUserIds.Of("user-1")),
                Guid.NewGuid(),
                null,
                Action,
                Targets,
                Request,
                State
            ).ToString(),
            StringComparison.Ordinal
        );
    }

    private static async Task SchemaAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(
            postgres,
            identity: false
        );
        await using ActionConfirmationContext context = f.CreateDbContext();
        IModel model = context.GetService<IDesignTimeModel>().Model;
        IReadOnlyList<MigrationOperation> operations = context
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(null, model.GetRelationalModel());
        CreateTableOperation confirmations = operations
            .OfType<CreateTableOperation>()
            .Single(table =>
                table.Name == "authentication_action_confirmations"
            );
        CreateTableOperation details = operations
            .OfType<CreateTableOperation>()
            .Single(table => table.Name == "authentication_audit_action");
        Assert.Equal(["Id"], confirmations.PrimaryKey!.Columns);
        Assert.Equal(["AuditId"], details.PrimaryKey!.Columns);
        Assert.Empty(details.ForeignKeys);
        Assert.All(
            confirmations.Columns.Where(column =>
                column.Name.EndsWith("Digest", StringComparison.Ordinal)
                || column.Name == "AccountKey"
            ),
            column =>
            {
                Assert.Equal(64, column.MaxLength);
                Assert.False(column.IsNullable);
            }
        );
        CreateIndexOperation[] indexes =
        [
            .. operations
                .OfType<CreateIndexOperation>()
                .Where(index =>
                    index.Table == "authentication_action_confirmations"
                ),
        ];
        Assert.Equal(2, indexes.Length);
        Assert.Contains(indexes, index =>
            index.Columns.SequenceEqual([
                "AccountKey",
                "Action",
                "CreatedUtcTicks",
            ])
        );
        Assert.Contains(indexes, index =>
            index.Columns.SequenceEqual(["ChallengeExpiresUtcTicks"])
        );
        Assert.All(indexes, index =>
        {
            Assert.False(index.IsUnique);
            Assert.Null(index.Filter);
        });
        Assert.DoesNotContain(
            operations.OfType<CreateIndexOperation>(),
            index => index.Table == "authentication_audit_action"
        );
        Assert.NotEmpty(
            context
                .GetService<IMigrationsSqlGenerator>()
                .Generate(operations, model)
        );
    }

    private static async Task HappyPathAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        ActionIssueOutcome issued = await f.Store()
            .IssueAsync(
                f.Ask() with
                {
                    Phrase = "Billing API",
                    Assurance = new(
                        AuthenticationAssurance.MultiFactor,
                        TimeSpan.FromMinutes(5)
                    ),
                },
                Start
            );
        Assert.Equal(ActionIssueStatus.Issued, issued.Status);
        Assert.Equal(22, issued.ChallengeId!.Length);
        Assert.Equal(Start.AddMinutes(5), issued.ExpiresAt);
        Assert.Equal(5, issued.AttemptsLeft);

        ActionChallenge challenge = (
            await f.Store()
                .FindChallengeAsync(
                    issued.ChallengeId,
                    f.Subject,
                    f.Session,
                    Start.AddSeconds(10)
                )
        )!;
        Assert.Equal(Action, challenge.Action);
        Assert.Equal(f.Context, challenge.ContextId);
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            challenge.Assurance!.Level
        );
        Assert.Null(challenge.CooldownRemaining);
        Assert.True(challenge.PhraseMatches("billing api"));
        // Another session or subject never sees it.
        Assert.Null(
            await f.Store()
                .FindChallengeAsync(
                    issued.ChallengeId,
                    f.Subject,
                    Guid.NewGuid(),
                    Start.AddSeconds(10)
                )
        );
        Assert.Null(
            await f.Store()
                .FindChallengeAsync(
                    issued.ChallengeId,
                    new("cloud", TestUserIds.Of("user-2")),
                    f.Session,
                    Start.AddSeconds(10)
                )
        );

        ActionTicket ticket = (
            await f.Store()
                .VerifyAsync(
                    challenge,
                    new(
                        Start.AddSeconds(20),
                        AuthenticationAssurance.MultiFactor,
                        3
                    )
                    {
                        Method = "totp",
                    },
                    Start.AddSeconds(20)
                )
        )!;
        Assert.Equal(66, ticket.Value.Length);
        Assert.StartsWith(
            issued.ChallengeId + ".",
            ticket.Value,
            StringComparison.Ordinal
        );
        Assert.Equal(Start.AddSeconds(20).AddMinutes(2), ticket.ExpiresAt);
        // Verified once: the challenge is gone for a second verification.
        Assert.Null(
            await f.Store()
                .FindChallengeAsync(
                    issued.ChallengeId,
                    f.Subject,
                    f.Session,
                    Start.AddSeconds(21)
                )
        );

        ActionTicketLookup lookup = await f.Store()
            .FindTicketAsync(
                ticket.Value,
                f.Subject,
                f.Session,
                Start.AddSeconds(30)
            );
        Assert.Equal(ActionTicketStatus.Usable, lookup.Status);
        Assert.Equal(issued.ChallengeId, lookup.ConfirmationId);
        Assert.Equal(Request, lookup.RequestDigest);
        Assert.Equal(State, lookup.StateDigest);
        Assert.Equal(Start.AddSeconds(20), lookup.AuthenticatedAt);

        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            ActionConsumption consumed = await f.Store(context)
                .ConsumeAsync(
                    f.Consume(ticket) with
                    {
                        OperationKey = "op-key-0123456789abcdef",
                    },
                    Start.AddSeconds(40)
                );
            Assert.Equal(issued.ChallengeId, consumed.ConfirmationId);
            Assert.Equal(Start.AddSeconds(40), consumed.ConsumedAt);
            Assert.False(context.ChangeTracker.HasChanges());
            Assert.Empty(context.ChangeTracker.Entries());
            await transaction.CommitAsync();
        }

        await using ActionConfirmationContext read = f.CreateDbContext();
        List<AuthenticationAuditRecord> audits =
            await read.Set<AuthenticationAuditRecord>()
                .AsNoTracking()
                .OrderBy(row => row.OccurredUtcTicks)
                .ToListAsync();
        Assert.Equal(
            [
                "Authentication.ActionConfirmed",
                "Authentication.ActionTicketConsumed",
            ],
            audits.Select(row => row.EventCode)
        );
        Assert.All(audits, row => Assert.Equal(f.Key, row.AccountKey));
        Dictionary<Guid, AuthenticationAuditActionRecord> details =
            await read.Set<AuthenticationAuditActionRecord>()
                .AsNoTracking()
                .ToDictionaryAsync(row => row.AuditId);
        AuthenticationAuditActionRecord confirmed = details[audits[0].Id];
        Assert.Equal("totp", confirmed.Method);
        Assert.Null(confirmed.TargetDigests);
        AuthenticationAuditActionRecord spent = details[audits[1].Id];
        Assert.Equal(Action, spent.Action);
        Assert.Equal("project", spent.ResourceKind);
        Assert.Equal(
            AuthenticationRules.Hash("action-target:p-1")
                + ","
                + AuthenticationRules.Hash("action-target:p-2"),
            spent.TargetDigests
        );
        Assert.Equal(
            AuthenticationRules.Hash(
                "action-operation:op-key-0123456789abcdef"
            ),
            spent.OperationDigest
        );
        Assert.Equal("totp", spent.Method);
        Assert.Equal(Request, spent.RequestDigest);
        Assert.Equal(State, spent.StateDigest);
        // Both events are chained with their detail in the content hash.
        foreach (AuthenticationAuditRecord audit in audits)
        {
            AuthenticationAuditChainRecord chain =
                await read.Set<AuthenticationAuditChainRecord>()
                    .AsNoTracking()
                    .SingleAsync(row => row.AuditId == audit.Id);
            Assert.Equal("Access:default", chain.ChainId);
            Assert.Equal(f.Session, chain.SessionId);
            Assert.Equal(
                chain.ContentHash,
                EfAccessChainSource<ActionConfirmationContext>.Recompute(
                    audit,
                    chain,
                    null,
                    details[audit.Id]
                )
            );
            Assert.NotEqual(
                chain.ContentHash,
                EfAccessChainSource<ActionConfirmationContext>.Recompute(
                    audit,
                    chain
                )
            );
        }
        ActionConfirmationRecord row =
            await read.Set<ActionConfirmationRecord>()
                .AsNoTracking()
                .SingleAsync();
        Assert.Equal(Start.AddSeconds(40).UtcTicks, row.ConsumedUtcTicks);
        Assert.Equal(
            ActionTicketStatus.Consumed,
            (
                await f.Store()
                    .FindTicketAsync(
                        ticket.Value,
                        f.Subject,
                        f.Session,
                        Start.AddSeconds(50)
                    )
            ).Status
        );
    }

    private static async Task ConcurrentAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        (_, ActionTicket ticket) = await f.VerifiedAsync();

        Exception?[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 6)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        await using ActionConfirmationContext context =
                            f.CreateDbContext();
                        try
                        {
                            await using IDbContextTransaction transaction =
                                await context.Database.BeginTransactionAsync();
                            await f.Store(context)
                                .ConsumeAsync(
                                    f.Consume(ticket),
                                    Start.AddMinutes(1)
                                );
                            await transaction.CommitAsync();
                            return null;
                        }
                        catch (ActionAlreadyCompletedException error)
                        {
                            return (Exception)error;
                        }
                    })
                )
        );

        Assert.Single(results, result => result is null);
        Assert.All(results.OfType<ActionAlreadyCompletedException>(), error =>
        {
            Assert.Equal(ticket.Value[..22], error.ConfirmationId);
            Assert.Equal(Start.AddMinutes(1), error.ConsumedAt);
        });
        Assert.Equal(
            5,
            results.OfType<ActionAlreadyCompletedException>().Count()
        );
        Assert.Equal(
            1,
            await f.EventsAsync("Authentication.ActionTicketConsumed")
        );
    }

    private static async Task RollbackAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        (_, ActionTicket ticket) = await f.VerifiedAsync();
        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            await f.Store(context)
                .ConsumeAsync(f.Consume(ticket), Start.AddMinutes(1));
            await transaction.RollbackAsync();
        }
        Assert.Equal(
            0,
            await f.EventsAsync("Authentication.ActionTicketConsumed")
        );
        Assert.Equal(
            ActionTicketStatus.Usable,
            (
                await f.Store()
                    .FindTicketAsync(
                        ticket.Value,
                        f.Subject,
                        f.Session,
                        Start.AddMinutes(1)
                    )
            ).Status
        );
        await using (ActionConfirmationContext again = f.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await again.Database.BeginTransactionAsync();
            await f.Store(again)
                .ConsumeAsync(f.Consume(ticket), Start.AddMinutes(1));
            await transaction.CommitAsync();
        }
        Assert.Equal(
            1,
            await f.EventsAsync("Authentication.ActionTicketConsumed")
        );
    }

    private static async Task OwnTransactionAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        var observer = new RecordingObserver();
        (_, ActionTicket joined) = await f.VerifiedAsync();
        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            await f.Store(context, observer)
                .ConsumeAsync(f.Consume(joined), Start.AddMinutes(1));
            await transaction.CommitAsync();
        }
        // Inside the host's transaction the consume cannot know the commit.
        Assert.DoesNotContain(
            "Authentication.ActionTicketConsumed",
            observer.Codes
        );

        (_, ActionTicket own) = await f.VerifiedAsync();
        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            await f.Store(context, observer)
                .ConsumeAsync(f.Consume(own), Start.AddMinutes(1));
            Assert.Null(context.Database.CurrentTransaction);
        }
        Assert.Equal(
            2,
            await f.EventsAsync("Authentication.ActionTicketConsumed")
        );
        Assert.Equal(
            ActionTicketStatus.Consumed,
            (
                await f.Store()
                    .FindTicketAsync(
                        own.Value,
                        f.Subject,
                        f.Session,
                        Start.AddMinutes(1)
                    )
            ).Status
        );
        Assert.Single(observer.Codes, code =>
            code == "Authentication.ActionTicketConsumed"
        );
    }

    private static async Task PendingChangesAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        (_, ActionTicket ticket) = await f.VerifiedAsync();
        await using ActionConfirmationContext context = f.CreateDbContext();
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync();
        // A product change made before the consume.
        context.Add(
            new AuthenticationAuditRecord
            {
                Id = Guid.NewGuid(),
                AuthorityHash = AuthenticationRules.Hash("cloud"),
                EventCode = "Product.Changed",
                OccurredUtcTicks = Start.UtcTicks,
            }
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Store(context)
                .ConsumeAsync(f.Consume(ticket), Start.AddMinutes(1))
        );
        await transaction.RollbackAsync();
        Assert.Equal(
            ActionTicketStatus.Usable,
            (
                await f.Store()
                    .FindTicketAsync(
                        ticket.Value,
                        f.Subject,
                        f.Session,
                        Start.AddMinutes(1)
                    )
            ).Status
        );
    }

    private static async Task LostRaceAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        (_, ActionTicket ticket) = await f.VerifiedAsync();
        await f.ConsumeAsync(ticket, Start.AddMinutes(1));

        ActionAlreadyCompletedException done =
            await Assert.ThrowsAsync<ActionAlreadyCompletedException>(() =>
                f.ConsumeAsync(ticket, Start.AddMinutes(1).AddSeconds(5))
            );
        Assert.Equal(ticket.Value[..22], done.ConfirmationId);
        Assert.Equal(Start.AddMinutes(1), done.ConsumedAt);

        ActionConfirmationException other =
            await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                f.ConsumeAsync(
                    ticket,
                    Start.AddMinutes(1).AddSeconds(5),
                    request: new string('c', 64)
                )
            );
        Assert.Equal(ActionConfirmationReason.Expired, other.Reason);
        Assert.Equal(
            1,
            await f.EventsAsync("Authentication.ActionTicketConsumed")
        );
    }

    private static async Task ForeignAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        (_, ActionTicket ticket) = await f.VerifiedAsync();
        var otherSession = Guid.NewGuid();
        AuthenticationSubject otherSubject = new(
            "cloud",
            TestUserIds.Of("user-2")
        );
        await f.AddSessionAsync(otherSession, f.Key);

        foreach (
            (AuthenticationSubject subject, Guid session) in new[]
            {
                (f.Subject, otherSession),
                (otherSubject, f.Session),
            }
        )
        {
            ActionTicketLookup lookup = await f.Store()
                .FindTicketAsync(
                    ticket.Value,
                    subject,
                    session,
                    Start.AddMinutes(1)
                );
            Assert.Equal(ActionTicketStatus.Foreign, lookup.Status);
            await f.Store()
                .RecordRejectedTicketAsync(
                    lookup,
                    subject,
                    session,
                    Start.AddMinutes(1)
                );
            ActionConfirmationException error =
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(
                        ticket,
                        Start.AddMinutes(1),
                        subject: subject,
                        session: session
                    )
                );
            Assert.Equal(ActionConfirmationReason.Expired, error.Reason);
        }

        await using (ActionConfirmationContext read = f.CreateDbContext())
        {
            List<AuthenticationAuditRecord> rejected =
                await read.Set<AuthenticationAuditRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.EventCode == "Authentication.ActionTicketRejected"
                    )
                    .ToListAsync();
            Assert.Equal(2, rejected.Count);
            Assert.All(rejected, row => Assert.Equal(f.Key, row.AccountKey));
            Assert.Contains(rejected, row =>
                row.ActorKey == AuthenticationRules.SubjectKey(otherSubject)
            );
            Assert.Contains(rejected, row => row.ActorKey is null);
            // The owner's other session is named; another subject's is not.
            Guid sameSubject = rejected.Single(row => row.ActorKey is null).Id;
            Guid otherOne = rejected.Single(row => row.ActorKey is not null).Id;
            Assert.Equal(
                otherSession,
                (
                    await read.Set<AuthenticationAuditChainRecord>()
                        .SingleAsync(row => row.AuditId == sameSubject)
                ).SessionId
            );
            Assert.Null(
                (
                    await read.Set<AuthenticationAuditChainRecord>()
                        .SingleAsync(row => row.AuditId == otherOne)
                ).SessionId
            );
        }
        ActionTicketLookup wrong = await f.Store()
            .FindTicketAsync(
                ticket.Value[..23] + AuthenticationRules.Token(),
                f.Subject,
                f.Session,
                Start.AddMinutes(1)
            );
        Assert.Equal(ActionTicketStatus.WrongSecret, wrong.Status);
        Assert.Null(wrong.RequestDigest);
        Assert.Equal(
            ActionTicketStatus.Unknown,
            (
                await f.Store()
                    .FindTicketAsync(
                        "not-a-ticket",
                        f.Subject,
                        f.Session,
                        Start
                    )
            ).Status
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            f.Store()
                .RecordRejectedTicketAsync(wrong, f.Subject, f.Session, Start)
        );
        // The owner still holds a usable ticket.
        await f.ConsumeAsync(ticket, Start.AddMinutes(1));
    }

    private static async Task RefusedAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();

        (_, ActionTicket expired) = await f.VerifiedAsync();
        DateTimeOffset after = Start.AddMinutes(2);
        Assert.Equal(
            ActionTicketStatus.Unusable,
            (
                await f.Store()
                    .FindTicketAsync(expired.Value, f.Subject, f.Session, after)
            ).Status
        );
        Assert.Equal(
            ActionConfirmationReason.Expired,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(expired, after)
                )
            ).Reason
        );
        Assert.Equal(
            ActionConfirmationReason.Expired,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync("not-a-ticket", after)
                )
            ).Reason
        );

        (_, ActionTicket changed) = await f.VerifiedAsync();
        Assert.Equal(
            ActionConfirmationReason.Changed,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(
                        changed,
                        Start.AddMinutes(1),
                        state: new string('d', 64)
                    )
                )
            ).Reason
        );
        Assert.Equal(
            ActionConfirmationReason.Changed,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(
                        changed,
                        Start.AddMinutes(1),
                        request: new string('c', 64)
                    )
                )
            ).Reason
        );
        Assert.Equal(
            ActionConfirmationReason.Changed,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(
                        changed,
                        Start.AddMinutes(1),
                        action: "project.archive"
                    )
                )
            ).Reason
        );
        Assert.Equal(
            ActionConfirmationReason.Expired,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(
                        changed.Value[..23] + AuthenticationRules.Token(),
                        Start.AddMinutes(1)
                    )
                )
            ).Reason
        );
        // None of the refusals spent it.
        await f.ConsumeAsync(changed, Start.AddMinutes(1));

        (_, ActionTicket stale) = await f.VerifiedAsync(
            f.Ask() with
            {
                Assurance = new(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromSeconds(30)
                ),
            }
        );
        // Verified at Start; 30 seconds of age allowed.
        await Assert.ThrowsAsync<ActionConfirmationException>(() =>
            f.ConsumeAsync(stale, Start.AddSeconds(31))
        );
        Assert.Equal(
            ActionConfirmationReason.Stale,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(stale, Start.AddSeconds(31))
                )
            ).Reason
        );
        await f.ConsumeAsync(stale, Start.AddSeconds(30));

        // An expired challenge cannot be loaded or verified.
        ActionChallenge late = await f.ChallengeAsync(f.Ask());
        Assert.Null(
            await f.Store()
                .FindChallengeAsync(
                    late.ChallengeId,
                    f.Subject,
                    f.Session,
                    Start.AddMinutes(5)
                )
        );
        Assert.Null(
            await f.Store()
                .VerifyAsync(
                    late,
                    new(Start, AuthenticationAssurance.Primary, 3),
                    Start.AddMinutes(5)
                )
        );
        Assert.Equal(
            2,
            await f.EventsAsync("Authentication.ActionTicketConsumed")
        );
    }

    private static async Task LockAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(
            postgres,
            configure: options => options.MaximumAttempts = 2
        );
        await f.InitializeAsync();
        ActionChallenge first = await f.ChallengeAsync(
            f.Ask() with
            {
                Phrase = "Billing API",
            }
        );
        ActionChallenge replacement = await f.ChallengeAsync(
            f.Ask() with
            {
                Phrase = "Billing API",
            }
        );
        Assert.Equal(2, first.AttemptsLeft);

        ActionMismatchOutcome one = await f.Store()
            .RecordMismatchAsync(first, Start.AddSeconds(1));
        Assert.Equal(ActionMismatchStatus.Mismatch, one.Status);
        Assert.Equal(1, one.AttemptsLeft);
        // A stale read of the attempts still spends exactly one more.
        ActionMismatchOutcome two = await f.Store()
            .RecordMismatchAsync(first, Start.AddSeconds(2));
        Assert.Equal(ActionMismatchStatus.Locked, two.Status);
        Assert.Equal(TimeSpan.FromMinutes(15), two.RetryAfter);
        Assert.Equal(
            ActionMismatchStatus.Expired,
            (
                await f.Store().RecordMismatchAsync(first, Start.AddSeconds(3))
            ).Status
        );
        Assert.Equal(
            1,
            await f.EventsAsync("Authentication.ActionConfirmationLocked")
        );
        Assert.Null(
            await f.Store()
                .FindChallengeAsync(
                    first.ChallengeId,
                    f.Subject,
                    f.Session,
                    Start.AddSeconds(3)
                )
        );
        Assert.Null(
            await f.Store()
                .VerifyAsync(
                    first,
                    new(Start, AuthenticationAssurance.Primary, 3),
                    Start.AddSeconds(3)
                )
        );

        // The replacement keeps its attempts but sees the cooldown.
        ActionChallenge open = (
            await f.Store()
                .FindChallengeAsync(
                    replacement.ChallengeId,
                    f.Subject,
                    f.Session,
                    Start.AddSeconds(4)
                )
        )!;
        Assert.Equal(2, open.AttemptsLeft);
        Assert.Equal(
            TimeSpan.FromMinutes(15) - TimeSpan.FromSeconds(2),
            open.CooldownRemaining
        );
        ActionIssueOutcome refused = await f.Store()
            .IssueAsync(f.Ask(), Start.AddSeconds(4));
        Assert.Equal(ActionIssueStatus.Cooldown, refused.Status);
        Assert.Equal(
            TimeSpan.FromMinutes(15) - TimeSpan.FromSeconds(2),
            refused.RetryAfter
        );
        Assert.Null(refused.ChallengeId);
        // Another action is not cooled down.
        Assert.Equal(
            ActionIssueStatus.Issued,
            (
                await f.Store()
                    .IssueAsync(
                        f.Ask() with
                        {
                            Action = "project.archive",
                        },
                        Start.AddSeconds(4)
                    )
            ).Status
        );
        DateTimeOffset cooled = Start.AddSeconds(2).AddMinutes(15);
        Assert.Equal(
            ActionIssueStatus.Cooldown,
            (await f.Store().IssueAsync(f.Ask(), cooled.AddTicks(-1))).Status
        );
        Assert.Equal(
            ActionIssueStatus.Issued,
            (await f.Store().IssueAsync(f.Ask(), cooled)).Status
        );
    }

    private static async Task WindowAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(
            postgres,
            configure: options => options.ChallengesPerWindow = 3
        );
        await f.InitializeAsync();
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(
                ActionIssueStatus.Issued,
                (
                    await f.Store().IssueAsync(f.Ask(), Start.AddMinutes(i))
                ).Status
            );
        }
        ActionIssueOutcome full = await f.Store()
            .IssueAsync(f.Ask(), Start.AddMinutes(3));
        Assert.Equal(ActionIssueStatus.WindowExceeded, full.Status);
        // The first challenge leaves the 15-minute window at 10:15.
        Assert.Equal(TimeSpan.FromMinutes(12), full.RetryAfter);
        Assert.Equal(
            ActionIssueStatus.Issued,
            (
                await f.Store()
                    .IssueAsync(
                        f.Ask() with
                        {
                            Action = "project.archive",
                        },
                        Start.AddMinutes(3)
                    )
            ).Status
        );
        Assert.Equal(
            ActionIssueStatus.Issued,
            (
                await f.Store()
                    .IssueAsync(
                        f.Ask() with
                        {
                            Subject = new("cloud", TestUserIds.Of("user-2")),
                        },
                        Start.AddMinutes(3)
                    )
            ).Status
        );
        Assert.Equal(
            ActionIssueStatus.WindowExceeded,
            (
                await f.Store()
                    .IssueAsync(f.Ask(), Start.AddMinutes(15).AddTicks(-1))
            ).Status
        );
        Assert.Equal(
            ActionIssueStatus.Issued,
            (await f.Store().IssueAsync(f.Ask(), Start.AddMinutes(15))).Status
        );
    }

    private static async Task PurgeAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        var retention = TimeSpan.FromDays(1);
        long created = Start.UtcTicks;
        // Each row is held longest by a different term.
        ActionConfirmationRecord byChallenge = Row(
            created,
            challenge: Start.AddHours(2),
            ticket: null,
            locked: null
        );
        ActionConfirmationRecord byTicket = Row(
            created,
            challenge: Start.AddMinutes(5),
            ticket: Start.AddHours(3),
            locked: null
        );
        ActionConfirmationRecord byLock = Row(
            created,
            challenge: Start.AddMinutes(5),
            ticket: null,
            locked: Start.AddHours(4)
        );
        ActionConfirmationRecord byWindow = Row(
            created,
            challenge: Start.AddMinutes(5),
            ticket: null,
            locked: null
        );
        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            context.AddRange(byChallenge, byTicket, byLock, byWindow);
            await context.SaveChangesAsync();
        }
        (Guid Id, DateTimeOffset Due)[] cases =
        [
            (byWindow.Id, Start.AddMinutes(15) + retention),
            (byChallenge.Id, Start.AddHours(2) + retention),
            (byTicket.Id, Start.AddHours(3) + retention),
            (byLock.Id, Start.AddHours(4).AddMinutes(15) + retention),
        ];
        EfActionConfirmationStore<ActionConfirmationContext> store = f.Store(
            batchSize: 1
        );
        foreach ((Guid id, DateTimeOffset due) in cases)
        {
            Assert.Equal(0, await store.PurgeAsync(due.AddTicks(-1)));
            Assert.True(await f.ExistsAsync(id));
            Assert.Equal(1, await store.PurgeAsync(due));
            Assert.False(await f.ExistsAsync(id));
        }

        // Several rows due at once are deleted in batches.
        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            for (int i = 0; i < 3; i++)
            {
                context.Add(Row(created, Start.AddMinutes(5), null, null));
            }
            await context.SaveChangesAsync();
        }
        Assert.Equal(3, await store.PurgeAsync(Start.AddDays(2)));

        ActionConfirmationRecord Row(
            long createdTicks,
            DateTimeOffset challenge,
            DateTimeOffset? ticket,
            DateTimeOffset? locked
        ) =>
            new()
            {
                Id = Guid.NewGuid(),
                AuthorityHash = AuthenticationRules.Hash("cloud"),
                AccountKey = f.Key,
                SessionId = f.Session,
                Action = Action,
                RequestDigest = Request,
                StateDigest = State,
                State = locked is null ? 0 : 2,
                LockedUtcTicks = locked?.UtcTicks,
                CreatedUtcTicks = createdTicks,
                ChallengeExpiresUtcTicks = challenge.UtcTicks,
                TicketExpiresUtcTicks = ticket?.UtcTicks,
            };
    }

    private static async Task RevokedAsync(bool postgres)
    {
        await using var f = new ActionConfirmationFixture(postgres);
        await f.InitializeAsync();
        (_, ActionTicket revoked) = await f.VerifiedAsync();
        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            await context
                .Set<InteractiveSessionRecord>()
                .Where(row => row.Id == f.Session)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.RevokedUtcTicks,
                        Start.UtcTicks
                    )
                );
        }
        Assert.Equal(
            ActionConfirmationReason.Expired,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(revoked, Start.AddMinutes(1))
                )
            ).Reason
        );
        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            await context
                .Set<InteractiveSessionRecord>()
                .Where(row => row.Id == f.Session)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.RevokedUtcTicks, (long?)null)
                );
        }

        (_, ActionTicket changed) = await f.VerifiedAsync();
        await using (ActionConfirmationContext context = f.CreateDbContext())
        {
            await context
                .Set<AuthenticationAccountRecord>()
                .Where(row => row.Key == f.Key)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.SecurityVersion, 4L)
                );
        }
        Assert.Equal(
            ActionConfirmationReason.Expired,
            (
                await Assert.ThrowsAsync<ActionConfirmationException>(() =>
                    f.ConsumeAsync(changed, Start.AddMinutes(1))
                )
            ).Reason
        );
        // Verified again under the new version, it is spent.
        (_, ActionTicket current) = await f.VerifiedAsync(securityVersion: 4);
        await f.ConsumeAsync(current, Start.AddMinutes(1));
        Assert.Equal(
            1,
            await f.EventsAsync("Authentication.ActionTicketConsumed")
        );
    }

    private sealed class RetryingStrategy(
        ExecutionStrategyDependencies dependencies
    ) : ExecutionStrategy(dependencies, 3, TimeSpan.Zero)
    {
        protected override bool ShouldRetryOn(Exception exception) =>
            exception is SqliteException;
    }

    // Commits, then reports a transient failure once.
    private sealed class LostCommit : DbTransactionInterceptor
    {
        public bool Fired { get; private set; }

        public override Task TransactionCommittedAsync(
            System.Data.Common.DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            if (Fired)
            {
                return Task.CompletedTask;
            }
            Fired = true;
            throw new SqliteException("Injected lost commit answer.", 5);
        }
    }

    private sealed class RecordingObserver : IAccessContextObserver
    {
        public List<string> Codes { get; } = [];

        public Task OnAccessAsync(
            AccessContextEvent accessEvent,
            CancellationToken cancellationToken
        )
        {
            lock (Codes)
            {
                Codes.Add(accessEvent.EventCode);
            }
            return Task.CompletedTask;
        }
    }
}

internal sealed class ActionConfirmationContext(
    DbContextOptions<ActionConfirmationContext> options,
    bool identity
) : DbContext(options)
{
    public bool Identity { get; } = identity;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditActionConfiguration()
        );
        modelBuilder.ApplyTasselliAccessChainTables();
        if (Identity)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration()
            );
        }
    }
}

internal sealed class ActionConfirmationCacheKeyFactory : IModelCacheKeyFactory
{
    public object Create(DbContext context, bool designTime) =>
        (
            context.GetType(),
            context is ActionConfirmationContext { Identity: true },
            designTime
        );
}

internal sealed class ActionConfirmationFixture
    : IDbContextFactory<ActionConfirmationContext>,
        IAsyncDisposable
{
    private static readonly DateTimeOffset Start = new(
        2026,
        12,
        4,
        10,
        0,
        0,
        TimeSpan.Zero
    );

    private readonly DbContextOptions<ActionConfirmationContext> _options;
    private readonly bool _identity;
    private ActionConfirmationContext? _idle;

    public bool Postgres { get; }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-actions-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public ActionConfirmationStoreOptions Options { get; } = new();

    public AuthenticationSubject Subject { get; } =
        new("cloud", TestUserIds.Of("user-1"));

    public string Key => AuthenticationRules.SubjectKey(Subject);

    public Guid Session { get; } = Guid.NewGuid();

    public string Context { get; } = "team-7";

    public IAuthenticationStateProtector Protector { get; } =
        new DataProtectionAuthenticationStateProtector(
            new EphemeralDataProtectionProvider()
        );

    public ActionConfirmationFixture(
        bool postgres,
        bool identity = true,
        Action<ActionConfirmationStoreOptions>? configure = null
    )
    {
        Postgres = postgres;
        _identity = identity;
        configure?.Invoke(Options);
        var options = new DbContextOptionsBuilder<ActionConfirmationContext>();
        if (postgres)
        {
            // No retrying strategy: the tests open the host's transaction
            // themselves, as a product does around its business change.
            TestServer.Use(options, "actions");
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        _options = options
            .ReplaceService<
                IModelCacheKeyFactory,
                ActionConfirmationCacheKeyFactory
            >()
            .Options;
    }

    public ActionConfirmationContext CreateDbContext() =>
        new(_options, _identity);

    public async Task InitializeAsync()
    {
        await using ActionConfirmationContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
        if (_identity)
        {
            context.Add(
                new AuthenticationAccountRecord
                {
                    Key = Key,
                    SecurityVersion = 3,
                    ProtectedPayload = "payload",
                }
            );
            await context.SaveChangesAsync();
            await AddSessionAsync(Session, Key);
        }
    }

    public async Task AddSessionAsync(Guid id, string key)
    {
        if (!_identity)
        {
            return;
        }
        await using ActionConfirmationContext context = CreateDbContext();
        context.Add(
            new InteractiveSessionRecord
            {
                Id = id,
                AccountKey = key,
                ApplicationId = "test-product",
                ClientId = "client",
                BindingHash = AuthenticationRules.Hash("binding"),
                SecurityVersion = 3,
                CreatedUtcTicks = 0,
                AbsoluteExpiresUtcTicks = DateTimeOffset.MaxValue.UtcTicks,
                RefreshExpiresUtcTicks = DateTimeOffset.MaxValue.UtcTicks,
                ProtectedAuthentication = "sealed",
                ContextKey = Context,
            }
        );
        await context.SaveChangesAsync();
    }

    // A store whose scoped context is a fresh one (operations other than
    // the consume never touch it).
    public EfActionConfirmationStore<ActionConfirmationContext> Store(
        ActionConfirmationContext? context = null,
        IAccessContextObserver? observer = null,
        int batchSize = 500
    ) =>
        new(
            this,
            context ?? (_idle ??= CreateDbContext()),
            Microsoft.Extensions.Options.Options.Create(Options),
            Protector,
            observer is null ? null : new AccessContextAccessor(),
            null,
            observer is null ? [] : [observer]
        )
        {
            BatchSize = batchSize,
        };

    public ActionChallengeRequest Ask() =>
        new(
            Subject,
            Session,
            Context,
            "project.delete",
            new('a', 64),
            new('b', 64)
        )
        {
            SecurityVersion = 3,
        };

    public async Task<ActionChallenge> ChallengeAsync(
        ActionChallengeRequest ask
    )
    {
        ActionIssueOutcome issued = await Store().IssueAsync(ask, Start);
        Assert.Equal(ActionIssueStatus.Issued, issued.Status);
        return (
            await Store()
                .FindChallengeAsync(
                    issued.ChallengeId!,
                    ask.Subject,
                    Session,
                    Start
                )
        )!;
    }

    public async Task<(ActionChallenge, ActionTicket)> VerifiedAsync(
        ActionChallengeRequest? ask = null,
        long securityVersion = 3
    )
    {
        ActionChallenge challenge = await ChallengeAsync(ask ?? Ask());
        ActionTicket ticket = (
            await Store()
                .VerifyAsync(
                    challenge,
                    new(
                        Start,
                        AuthenticationAssurance.Primary,
                        securityVersion
                    ),
                    Start
                )
        )!;
        return (challenge, ticket);
    }

    public ActionConsumeRequest Consume(
        ActionTicket ticket,
        AuthenticationSubject? subject = null,
        Guid? session = null,
        string? request = null,
        string? state = null,
        string? action = null
    ) =>
        new(
            ticket.Value,
            subject ?? Subject,
            session ?? Session,
            Context,
            action ?? "project.delete",
            [new("project", "p-2"), new("project", "p-1")],
            request ?? new('a', 64),
            state ?? new('b', 64)
        );

    public Task ConsumeAsync(
        ActionTicket ticket,
        DateTimeOffset now,
        AuthenticationSubject? subject = null,
        Guid? session = null,
        string? request = null,
        string? state = null,
        string? action = null
    ) =>
        ConsumeAsync(
            ticket.Value,
            now,
            subject,
            session,
            request,
            state,
            action
        );

    public async Task ConsumeAsync(
        string ticket,
        DateTimeOffset now,
        AuthenticationSubject? subject = null,
        Guid? session = null,
        string? request = null,
        string? state = null,
        string? action = null
    )
    {
        await using ActionConfirmationContext context = CreateDbContext();
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync();
        await Store(context)
            .ConsumeAsync(
                Consume(
                    new(ticket, now),
                    subject,
                    session,
                    request,
                    state,
                    action
                ),
                now
            );
        await transaction.CommitAsync();
    }

    public async Task<int> EventsAsync(string code)
    {
        await using ActionConfirmationContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == code);
    }

    public async Task<bool> ExistsAsync(Guid id)
    {
        await using ActionConfirmationContext context = CreateDbContext();
        return await context
            .Set<ActionConfirmationRecord>()
            .AnyAsync(row => row.Id == id);
    }

    public async ValueTask DisposeAsync()
    {
        if (_idle is not null)
        {
            await _idle.DisposeAsync();
        }
        if (Postgres)
        {
            await using ActionConfirmationContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        else if (File.Exists(Path))
        {
            File.Delete(Path);
        }
    }
}
