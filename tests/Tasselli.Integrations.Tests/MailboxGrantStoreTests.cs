using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

// The stored consents of mailboxes (RFC 0022): the store, the writer that
// joins the host's transaction, and a completion next to a revocation.
public sealed class MailboxGrantStoreTests
{
    private static readonly TimeSpan Due = TimeSpan.FromMinutes(15);

    [Fact]
    public Task SqliteAConsentIsSavedWithTheRowOfTheHostOrNotAtAll() =>
        SavedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAConsentIsSavedWithTheRowOfTheHostOrNotAtAll() =>
        SavedAsync(true);

    [Fact]
    public Task SqliteIdsThatDifferOnlyInCaseAreTwoMailboxes() =>
        CaseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresIdsThatDifferOnlyInCaseAreTwoMailboxes() =>
        CaseAsync(true);

    [Fact]
    public Task SqliteNoWriteLandsOnALaterConsentOfTheConnection() =>
        LaterConsentAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresNoWriteLandsOnALaterConsentOfTheConnection() =>
        LaterConsentAsync(true);

    [Fact]
    public Task SqliteTwoNodesThatEndOneConsentReportItOnce() =>
        EndedOnceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoNodesThatEndOneConsentReportItOnce() =>
        EndedOnceAsync(true);

    [Fact]
    public Task SqliteNodesThatMakeTheKeyAtOnceShareIt() => KeyRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresNodesThatMakeTheKeyAtOnceShareIt() =>
        KeyRaceAsync(true);

    [Fact]
    public Task SqliteACompletionTakesTheWaitingRevocationBack() =>
        TakenBackAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresACompletionTakesTheWaitingRevocationBack() =>
        TakenBackAsync(true);

    [Fact]
    public Task SqliteAClaimBeforeTheHostSavesFailsTheSave() =>
        ClaimedMeanwhileAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAClaimBeforeTheHostSavesFailsTheSave() =>
        ClaimedMeanwhileAsync(true);

    [Fact]
    public Task SqliteACompletionDuringOrAfterACallIsRefused() =>
        CalledAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresACompletionDuringOrAfterACallIsRefused() =>
        CalledAsync(true);

    [Fact]
    public Task SqliteADisconnectDuringACompletionKeepsTheNewConsent() =>
        DisconnectDuringAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresADisconnectDuringACompletionKeepsTheNewConsent() =>
        DisconnectDuringAsync(true);

    [Fact]
    public Task SqliteEachTenantHasItsOwnConsentsAndKey() =>
        TenantsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEachTenantHasItsOwnConsentsAndKey() =>
        TenantsAsync(true);

    [Fact]
    public async Task AConsentThatCannotBeReadIsDeletedWithoutARevocation()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false, tenants: 2);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a", index: 0));
        await node.ConnectAsync(f.Consent("b", "other", index: 0));
        await node.ConnectAsync(f.Consent("a", index: 1));
        string payload = (await f.GrantAsync("a", 0))!.ProtectedPayload!;

        // Copied to another connection, and to another database.
        await f.EditAsync<MailboxGrantRecord>(
            row => row.ProtectedPayload = payload,
            row => row.ConnectionId == "b",
            0
        );
        await f.EditAsync<MailboxGrantRecord>(
            row => row.ProtectedPayload = payload,
            row => row.ConnectionId == "a",
            1
        );
        Assert.True(await node.DisconnectAsync("b", index: 0));
        Assert.True(await node.DisconnectAsync("a", index: 1));

        Assert.Null(await f.GrantAsync("b", 0));
        Assert.Null(await f.GrantAsync("a", 1));
        Assert.Empty(await f.RevocationsAsync(0));
        Assert.Empty(await f.RevocationsAsync(1));
        // Not in silence: the person can still end it at the provider.
        Assert.Equal(
            ["b 0 google-mail RevocationAbandoned"],
            await f.NotesAsync(0)
        );
        Assert.Equal(
            ["a 1 google-mail RevocationAbandoned"],
            await f.NotesAsync(1)
        );
        Assert.Equal(2, f.Log.Warnings.Count);

        // An observer that throws stops the disconnect, and nobody is told
        // when no revocation was asked for.
        await node.ConnectAsync(f.Consent("c", "third", index: 0));
        await f.EditAsync<MailboxGrantRecord>(
            row => row.ProtectedPayload = "damaged",
            row => row.ConnectionId == "c",
            0
        );
        f.Observer.Failure = () => new InvalidCastException();
        await using DbContext context = f.Open(0);
        await Assert.ThrowsAsync<InvalidCastException>(() =>
            node.Writer.DisconnectAsync("c", context)
        );
        Assert.DoesNotContain(
            context.ChangeTracker.Entries<MailboxGrantRecord>(),
            entry => entry.State == EntityState.Deleted
        );
        context.ChangeTracker.Clear();
        Assert.True(
            await node.Writer.DisconnectAsync(
                "c",
                context,
                revokeAtProvider: false
            )
        );
        Assert.Equal(2, f.Log.Warnings.Count);
    }

    [Theory]
    [MemberData(
        nameof(PlayedProtector.Outages),
        MemberType = typeof(PlayedProtector)
    )]
    public async Task AProtectorThatDoesNotAnswerStopsTheDisconnect(Type outage)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a"));
        f.Protector.Fail(outage);
        await using MailboxGrantContext context = f.CreateDbContext();

        await Assert.ThrowsAsync<CryptographicException>(() =>
            node.Writer.DisconnectAsync("a", context)
        );

        Assert.False(context.ChangeTracker.HasChanges());
        // Without a revocation nothing has to be opened.
        Assert.True(
            await node.Writer.DisconnectAsync(
                "a",
                context,
                revokeAtProvider: false
            )
        );
        await context.SaveChangesAsync();
        Assert.Null(await f.GrantAsync("a"));
        Assert.Empty(await f.RevocationsAsync());
        Assert.False(await node.DisconnectAsync("a"));
    }

    [Fact]
    public async Task ADisconnectAndANewConsentShareOneSave()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a"));
        long before = (await f.GrantAsync("a"))!.Version;
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            context.ChangeTracker.AutoDetectChangesEnabled = false;
            Assert.True(await node.Writer.DisconnectAsync("a", context));
            Assert.False(await node.Writer.DisconnectAsync("a", context));
            await node.Writer.SaveAsync(f.Consent("a", "second"), context);
            await context.SaveChangesAsync();
        }
        MailboxGrantRecord row = (await f.GrantAsync("a"))!;
        Assert.Equal(before + 1, row.Version);
        Assert.Single(await f.RevocationsAsync());

        // The clock did not move: the version still does.
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            context.ChangeTracker.AutoDetectChangesEnabled = false;
            await node.Writer.SaveAsync(
                f.Consent("a", "second", large: false),
                context
            );
            await context.SaveChangesAsync();
        }
        row = (await f.GrantAsync("a"))!;
        Assert.Equal(before + 2, row.Version);
        Assert.False(row.LargeMessages);
    }

    // Two flows for one mailbox that both found it without a consent, on a
    // host that forgot to compare the revision.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AConsentOfAnotherAccountIsNeverReplaced(bool ended)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("b", "second"));
        await node.DisconnectAsync("b");
        await node.ConnectAsync(f.Consent("a", "first", token: "first"));
        if (ended)
        {
            await node.Store.TryEndAsync(
                (await node.Store.FindAsync("a", null, default))!,
                f.Clock.Now,
                default
            );
        }
        MailboxGrantRecord before = (await f.GrantAsync("a"))!;
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                node.Writer.SaveAsync(f.Consent("a", "second"), context)
            );
            // Nor is the waiting revocation of that account taken back.
            Assert.False(context.ChangeTracker.HasChanges());
        }
        MailboxGrantRecord after = (await f.GrantAsync("a"))!;
        Assert.Equal(before.Version, after.Version);
        Assert.Equal(before.ProtectedPayload, after.ProtectedPayload);

        await node.ConnectAsync(f.Consent("a", "first"));
        await node.DisconnectAsync("a");
        await node.ConnectAsync(f.Consent("a", "second"));
        Assert.Null((await f.GrantAsync("a"))!.EndedUtcTicks);
    }

    // The same race with one person and two mailboxes.
    [Theory]
    [InlineData(null, "sales@example.com")]
    [InlineData("sales@example.com", null)]
    [InlineData("sales@example.com", "support@example.com")]
    public async Task AConsentForAnotherMailboxIsNeverReplaced(
        string? first,
        string? second
    )
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(For(first));
        MailboxGrantRecord before = (await f.GrantAsync("a"))!;
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                node.Writer.SaveAsync(For(second), context)
            );
            Assert.False(context.ChangeTracker.HasChanges());
        }
        MailboxGrantRecord after = (await f.GrantAsync("a"))!;
        Assert.Equal(before.Version, after.Version);
        Assert.Equal(before.ProtectedPayload, after.ProtectedPayload);

        await node.ConnectAsync(For(first?.ToUpperInvariant()));
        await node.DisconnectAsync("a");
        await node.ConnectAsync(For(second));

        MailboxConsent For(string? mailbox) =>
            f.Consent(
                "a",
                provider: MailboxGrantFixture.Microsoft,
                sharedMailbox: mailbox
            );
    }

    [Fact]
    public async Task OnlyTheConsentOfThisDatabaseAndPersonIsSaved()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false, tenants: 2);
        await using MailboxGrantFixture.Node node = f.Start();
        await using DbContext context = f.Open(1);
        MailboxConsent consent = f.Consent("a", index: 1);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.Writer.SaveAsync(f.Consent("a", index: 0), context)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.Writer.SaveAsync(f.Consent("a"), context)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            node.Writer.SaveAsync(
                consent with
                {
                    Subject = MailboxGrantFixture.Bob,
                },
                context
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            node.Writer.SaveAsync(
                consent with
                {
                    Grant = consent.Grant with { EndedAt = f.Clock.Now },
                },
                context
            )
        );
        Assert.False(context.ChangeTracker.HasChanges());
        // Not "no consent": the flow would then accept any account.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.Store.FindAsync("a", null, default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            node.Store.FindAsync("a", 7, default)
        );
    }

    [Fact]
    public async Task AKeyThatIsLostOrUnreadableIsNeverReplaced()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using (MailboxGrantFixture.Node node = f.Start())
        {
            await node.ConnectAsync(f.Consent("a"));
        }
        await f.EditAsync<MailboxGrantRecord>(
            row => row.ProtectedPayload = "damaged",
            row => row.KeyHash == MailboxGrantKey.RowKey
        );
        await RefusedAsync("cannot be read");
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            await context
                .Set<MailboxGrantRecord>()
                .Where(row => row.KeyHash == MailboxGrantKey.RowKey)
                .ExecuteDeleteAsync();
        }
        await RefusedAsync("is missing");

        // Only a revocation is left: a new key would hide it.
        await using (MailboxGrantFixture.Node node = f.Start())
        {
            await node.DisconnectAsync("a");
        }
        await RefusedAsync("is missing");

        async Task RefusedAsync(string message)
        {
            await using MailboxGrantFixture.Node node = f.Start();
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    node.ConnectAsync(f.Consent("b"))
                );
            Assert.Contains(message, error.Message, StringComparison.Ordinal);
            // The pass works without it.
            await node.PassAsync();
            Assert.Null(await f.GrantAsync("b"));
        }
    }

    [Fact]
    public async Task OnSqliteTheFirstConsentNeedsTheKeyBeforeTheHostWrites()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false, timeout: 1);
        await using MailboxGrantFixture.Node node = f.Start();

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            InTransactionAsync(node)
        );
        Assert.Null(await f.GrantAsync("a"));

        await node.PassAsync();
        await using MailboxGrantFixture.Node other = f.Start();
        await InTransactionAsync(other);
        Assert.NotNull(await f.GrantAsync("a"));

        async Task InTransactionAsync(MailboxGrantFixture.Node on)
        {
            await using MailboxGrantContext context = f.CreateDbContext();
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            context.Add(new HostMailbox { Id = "a" });
            await context.SaveChangesAsync();
            await on.Writer.SaveAsync(f.Consent("a"), context);
            await context.SaveChangesAsync();
            await transaction.CommitAsync();
        }
    }

    [Fact]
    public async Task AWriteWhoseAnswerIsLostIsOneWrite()
    {
        var commit = new FailingCommit();
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(
                false,
                retry: true,
                interceptors: commit
            );
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a"));
        MailboxGrant grant = (await node.Store.FindAsync("a", null, default))!;

        commit.Arm(afterCommit: true);
        Assert.True(
            await node.Store.TryRenewAsync(grant, "new", f.Clock.Now, default)
        );
        grant = (await node.Store.FindAsync("a", null, default))!;
        commit.Arm(afterCommit: true);
        Assert.True(await node.Store.TryEndAsync(grant, f.Clock.Now, default));

        Assert.False(commit.Armed);
        Assert.Equal(["a  google-mail Ended"], await f.NotesAsync());
        // Without a lost answer the same write is a refusal.
        Assert.False(await node.Store.TryEndAsync(grant, f.Clock.Now, default));
    }

    [Fact]
    public async Task ARevocationOfMicrosoftNeverBlocksACompletion()
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(
            f.Consent("a", provider: MailboxGrantFixture.Microsoft)
        );
        await node.DisconnectAsync("a");
        f.Revocation.Result = new(ProviderTokenRevocationOutcome.Unsupported);
        f.Revocation.During = _ =>
            node.ConnectAsync(
                f.Consent("b", provider: MailboxGrantFixture.Microsoft)
            );

        await node.PassAsync();

        Assert.NotNull(await f.GrantAsync("b"));
        Assert.Single(f.Revocation.Calls);
        Assert.NotNull(
            Assert.Single(await f.RevocationsAsync()).FinishedUtcTicks
        );
    }

    [Fact]
    public async Task TheContextOfAHostThatMapsNothingIsUnchanged()
    {
        // A host that maps the mail of Tasselli and not the consents.
        await using var mail = new MailOutboxFixture();
        await using MailOutboxContext other = mail.CreateDbContext();
        Assert.Contains(other.Model.GetEntityTypes(), type =>
            type.ClrType == typeof(MailOutboxRecord)
        );
        Assert.DoesNotContain(other.Model.GetEntityTypes(), type =>
            type.ClrType == typeof(MailboxGrantRecord)
            || type.ClrType == typeof(MailboxRevocationRecord)
        );
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(false);
        await using MailboxGrantContext context = f.CreateDbContext();
        Assert.Equal(
            [
                "host_mailboxes",
                "host_notes",
                "mailbox_grants",
                "mailbox_revocations",
            ],
            context
                .Model.GetEntityTypes()
                .Select(type => type.GetTableName())
                .Order(StringComparer.Ordinal)
        );
    }

    private static async Task SavedAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        MailboxConsent consent = f.Consent("a", large: false);
        // Makes the key.
        await node.PassAsync();
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            await node.StageAsync(consent, context);
            await context.SaveChangesAsync();
            await transaction.RollbackAsync();
        }
        Assert.Null(await node.Store.FindAsync("a", null, default));

        await node.ConnectAsync(consent);
        MailboxGrant? found = await node.Store.FindAsync("a", null, default);
        Assert.Equal(consent.Grant, found);
        MailboxGrantRecord row = (await f.GrantAsync("a"))!;
        Assert.Equal(64, row.AccountHash!.Length);

        // A renewal, then the end; both raise the version by one.
        DateTimeOffset later = f.Clock.Now.AddDays(1);
        Assert.True(
            await node.Store.TryRenewAsync(found!, "new", later, default)
        );
        Assert.False(
            await node.Store.TryRenewAsync(found!, "old", later, default)
        );
        MailboxGrant renewed = found! with
        {
            Version = found.Version + 1,
            ProtectedPayload = "new",
            RenewedAt = later,
        };
        Assert.Equal(renewed, await node.Store.FindAsync("a", null, default));
        Assert.False(await node.Store.TryEndAsync(found, later, default));
        Assert.True(await node.Store.TryEndAsync(renewed, later, default));
        MailboxGrant ended = renewed with
        {
            Version = renewed.Version + 1,
            EndedAt = later,
        };
        Assert.Equal(ended, await node.Store.FindAsync("a", null, default));
        Assert.False(
            await node.Store.TryRenewAsync(ended, "late", later, default)
        );
        Assert.False(await node.Store.TryEndAsync(ended, later, default));
        Assert.Equal(["a  google-mail Ended"], await f.NotesAsync());
    }

    private static async Task CaseAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        // The table of the host may not keep them apart: only the consents.
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            await node.Writer.SaveAsync(f.Consent("Box", "one"), context);
            await node.Writer.SaveAsync(f.Consent("box", "two"), context);
            await context.SaveChangesAsync();
        }
        Assert.Null(await node.Store.FindAsync("BOX", null, default));
        Assert.True(await node.DisconnectAsync("box"));
        Assert.Equal(
            "Box",
            (await node.Store.FindAsync("Box", null, default))!.ConnectionId
        );
        Assert.Equal(
            "box",
            Assert.Single(await f.RevocationsAsync()).ConnectionId
        );
    }

    private static async Task LaterConsentAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("a"));
        MailboxGrant first = (await node.Store.FindAsync("a", null, default))!;
        Assert.True(
            await node.Store.TryRenewAsync(first, "new", f.Clock.Now, default)
        );
        MailboxGrant second = (await node.Store.FindAsync("a", null, default))!;

        // In flight across the disconnect, and across the new consent.
        await node.DisconnectAsync("a", revoke: false);
        Assert.False(
            await node.Store.TryRenewAsync(second, "old", f.Clock.Now, default)
        );
        f.Clock.Advance(TimeSpan.FromSeconds(1));
        await node.ConnectAsync(f.Consent("a", "another"));
        MailboxGrant current = (
            await node.Store.FindAsync("a", null, default)
        )!;
        foreach (MailboxGrant stale in new[] { first, second })
        {
            Assert.False(
                await node.Store.TryRenewAsync(
                    stale,
                    "old",
                    f.Clock.Now,
                    default
                )
            );
            Assert.False(
                await node.Store.TryEndAsync(stale, f.Clock.Now, default)
            );
        }
        Assert.Equal(current, await node.Store.FindAsync("a", null, default));
        Assert.Empty(await f.NotesAsync());

        // A renewal between the read of the writer and the save of the host:
        // neither a new consent nor a disconnect goes over it.
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
            node.ConnectAsync(f.Consent("a", "another"), () => RenewAsync("x"))
        );
        await using MailboxGrantContext context = f.CreateDbContext();
        await node.Writer.DisconnectAsync("a", context, false);
        await RenewAsync("y");
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
            context.SaveChangesAsync()
        );
        Assert.Equal("y", (await f.GrantAsync("a"))!.ProtectedPayload);

        async Task RenewAsync(string payload) =>
            Assert.True(
                await node.Store.TryRenewAsync(
                    (await node.Store.FindAsync("a", null, default))!,
                    payload,
                    f.Clock.Now,
                    default
                )
            );
    }

    private static async Task EndedOnceAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node one = f.Start();
        await using MailboxGrantFixture.Node two = f.Start();
        await one.ConnectAsync(f.Consent("a"));
        MailboxGrant grant = (await one.Store.FindAsync("a", null, default))!;
        // An observer that fails takes the end back.
        f.Observer.Failure = () => new InvalidCastException();
        await Assert.ThrowsAsync<InvalidCastException>(() =>
            one.Store.TryEndAsync(grant, f.Clock.Now, default)
        );
        Assert.Null((await f.GrantAsync("a"))!.EndedUtcTicks);
        f.Observer.Failure = null;

        bool[] ended = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(index =>
                    Task.Run(() =>
                        (index % 2 == 0 ? one : two).Store.TryEndAsync(
                            grant,
                            f.Clock.Now,
                            default
                        )
                    )
                )
        );

        Assert.Single(ended, done => done);
        Assert.Equal(["a  google-mail Ended"], await f.NotesAsync());
    }

    private static async Task KeyRaceAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        MailboxGrantFixture.Node[] nodes =
        [
            .. Enumerable.Range(0, 6).Select(_ => f.Start()),
        ];
        using var together = new Barrier(nodes.Length);
        await Task.WhenAll(
            nodes.Select(
                (node, index) =>
                    Task.Run(async () =>
                    {
                        together.SignalAndWait();
                        await node.ConnectAsync(f.Consent("box-" + index));
                    })
            )
        );
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            // One account, so one hash under one key.
            Assert.Single(
                await context
                    .Set<MailboxGrantRecord>()
                    .Where(row => row.AccountHash != null)
                    .Select(row => row.AccountHash)
                    .Distinct()
                    .ToListAsync()
            );
        }
        // A process wraps the key again once and still reads it afterwards.
        string wrapped = await KeyAsync();
        await nodes[0].PassAsync();
        string again = await KeyAsync();
        Assert.NotEqual(wrapped, again);
        await nodes[0].PassAsync();
        Assert.Equal(again, await KeyAsync());
        await using MailboxGrantFixture.Node late = f.Start();
        await late.ConnectAsync(f.Consent("late"));
        Assert.Equal(
            (await f.GrantAsync("box-0"))!.AccountHash,
            (await f.GrantAsync("late"))!.AccountHash
        );
        foreach (MailboxGrantFixture.Node node in nodes)
        {
            await node.DisposeAsync();
        }

        async Task<string> KeyAsync()
        {
            await using MailboxGrantContext context = f.CreateDbContext();
            return (
                await context
                    .Set<MailboxGrantRecord>()
                    .SingleAsync(row => row.KeyHash == MailboxGrantKey.RowKey)
            ).ProtectedPayload!;
        }
    }

    private static async Task TakenBackAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        // Added under a new id before the old one goes.
        await node.ConnectAsync(f.Consent("old"));
        await node.ConnectAsync(f.Consent("new"));
        await node.DisconnectAsync("old");
        f.Clock.Advance(Due);
        await node.PassAsync();
        Assert.Empty(f.Revocation.Calls);
        Assert.Empty(await f.RevocationsAsync());

        // And after it, with another client of the same project: the row is
        // gone with the save of the host, not before.
        await node.DisconnectAsync("new");
        await using (MailboxGrantContext context = f.CreateDbContext())
        {
            await node.Writer.SaveAsync(
                f.Consent("third", provider: "google-second"),
                context
            );
            Assert.Single(await f.RevocationsAsync());
            await context.SaveChangesAsync();
        }
        Assert.Empty(await f.RevocationsAsync());

        // Another account is not concerned.
        await node.DisconnectAsync("third");
        await node.ConnectAsync(f.Consent("fourth", "account-2"));
        MailboxRevocationRecord left = Assert.Single(
            await f.RevocationsAsync()
        );
        Assert.Equal("third", left.ConnectionId);
        f.Clock.Advance(Due);
        await node.PassAsync();
        ProviderTokenRevocationRequest call = Assert.Single(f.Revocation.Calls);
        Assert.Equal(
            MailboxGrantFixture.Account("account-1", "google-second"),
            call.Account
        );
        Assert.Equal(MailboxGrantFixture.Client, call.OAuthClientId);
        Assert.Equal(ProviderTokenType.RefreshToken, call.Type);
        Assert.NotNull(await f.GrantAsync("fourth"));
    }

    private static async Task ClaimedMeanwhileAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("old"));
        await node.DisconnectAsync("old");
        f.Clock.Advance(Due);

        // The writer has read the row, a node claims it, and the host saves
        // while the call is on its way.
        await using (MailboxGrantContext host = f.CreateDbContext())
        {
            await node.StageAsync(f.Consent("new"), host);
            bool failed = false;
            f.Revocation.During = async token =>
            {
                await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
                    host.SaveChangesAsync(token)
                );
                failed = true;
            };
            await node.PassAsync();
            Assert.True(failed);
            f.Revocation.During = null;
        }
        Assert.Single(f.Revocation.Calls);
        Assert.Null(await f.GrantAsync("new"));

        // The same when the call is over, and failed.
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await node.ConnectAsync(f.Consent("old"));
        await node.DisconnectAsync("old");
        f.Clock.Advance(Due);
        f.Revocation.Result = new(ProviderTokenRevocationOutcome.Unavailable);
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
            node.ConnectAsync(f.Consent("new"), () => node.PassAsync())
        );
        Assert.Null(await f.GrantAsync("new"));
        await using MailboxGrantContext context = f.CreateDbContext();
        Assert.False(
            await context.Set<HostMailbox>().AnyAsync(row => row.Id == "new")
        );
    }

    private static async Task CalledAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("old"));
        await node.DisconnectAsync("old");
        f.Clock.Advance(Due);
        DateTimeOffset early = f.Clock.Now.AddMinutes(-5);
        bool refused = false;
        f.Revocation.Result = new(ProviderTokenRevocationOutcome.Rejected);
        f.Revocation.During = async _ =>
        {
            await ConflictAsync(f.Clock.Now);
            refused = true;
        };
        await node.PassAsync();
        Assert.True(refused);

        // The call failed and waits for the next try, but it was made.
        await ConflictAsync(early);
        await ConflictAsync(f.Clock.Now);
        f.Clock.Advance(TimeSpan.FromSeconds(1));
        await node.ConnectAsync(f.Consent("new"));

        // The new consent took the token back, and an older flow that is still
        // on its way finds the call.
        MailboxRevocationRecord row = Assert.Single(await f.RevocationsAsync());
        Assert.NotNull(row.FinishedUtcTicks);
        Assert.Null(row.ProtectedPayload);
        Assert.Null(row.SubjectKey);
        await ConflictAsync(early);

        // The same after a call that succeeded, until the row goes.
        f.Revocation.During = null;
        f.Revocation.Result = new(ProviderTokenRevocationOutcome.Revoked);
        await node.DisconnectAsync("new");
        f.Clock.Advance(Due);
        early = f.Clock.Now.AddMinutes(-5);
        await node.PassAsync();
        Assert.Equal(2, f.Revocation.Calls.Count);
        await ConflictAsync(early);
        Assert.Null(await f.GrantAsync("again"));
        f.Clock.Advance(TimeSpan.FromSeconds(1));
        await node.ConnectAsync(f.Consent("again"));
        Assert.NotNull(await f.GrantAsync("again"));

        async Task ConflictAsync(DateTimeOffset started) =>
            await Assert.ThrowsAsync<MailboxConsentConflictException>(() =>
                node.ConnectAsync(f.Consent("again", started: started))
            );
    }

    private static async Task DisconnectDuringAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server);
        await using MailboxGrantFixture.Node node = f.Start();
        await node.ConnectAsync(f.Consent("old"));
        // The writer looked before the disconnect was there.
        await node.ConnectAsync(f.Consent("new"), () =>
            node.DisconnectAsync("old")
        );
        await node.PassAsync();
        Assert.Single(await f.RevocationsAsync());
        f.Clock.Advance(Due);
        await node.PassAsync();
        Assert.Empty(f.Revocation.Calls);
        Assert.Empty(await f.RevocationsAsync());
        Assert.NotNull(await f.GrantAsync("new"));
    }

    private static async Task TenantsAsync(bool server)
    {
        await using MailboxGrantFixture f =
            await MailboxGrantFixture.CreateAsync(server, tenants: 3);
        await using MailboxGrantFixture.Node node = f.Start();
        foreach (short index in new short[] { 1, 2 })
        {
            await node.ConnectAsync(
                f.Consent("a", index: index, token: "token-" + index)
            );
        }
        MailboxGrantRecord first = (await f.GrantAsync("a", 1))!;
        MailboxGrantRecord second = (await f.GrantAsync("a", 2))!;
        Assert.NotEqual(first.AccountHash, second.AccountHash);
        Assert.Null(await node.Store.FindAsync("a", 0, default));

        // The observer hears the database, inside the frame of its tenant.
        short? frame = null;
        f.Observer.Failure = () =>
        {
            frame = f.Router!.Current;
            return null;
        };
        MailboxGrant grant = (await node.Store.FindAsync("a", 1, default))!;
        Assert.Equal((short)1, grant.DatabaseIndex);
        Assert.True(await node.Store.TryEndAsync(grant, f.Clock.Now, default));
        Assert.Equal((short)1, frame);
        Assert.Equal(["a 1 google-mail Ended"], await f.NotesAsync(1));
        Assert.Null((await f.GrantAsync("a", 2))!.EndedUtcTicks);

        // Google ends the account in both, but no database looks at another.
        await node.DisconnectAsync("a", index: 1);
        f.Clock.Advance(Due);
        await node.PassAsync(1);
        await node.PassAsync(2);
        Assert.Equal(["token-1"], f.Revocation.Tokens);
        Assert.NotNull(await f.GrantAsync("a", 2));
    }
}
