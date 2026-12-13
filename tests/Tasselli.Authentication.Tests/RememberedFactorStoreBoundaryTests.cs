using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The edges of the remembered factor store: what a hash must look like
// before the database is asked, the instants at which a grant stops
// counting, the order of the eviction, the claim of an account that is gone
// and the client data of the audit rows.
public sealed partial class RememberedFactorStoreTests
{
    [Fact]
    public async Task AHashThatIsNotLowercaseHexNeverReachesTheDatabase()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        var factory = new UnreachableFactory();
        EfRememberedFactorStore<RememberedContext> store = StoreOf(factory, f);
        string hash = AuthenticationRules.Hash("remembered-factor:s");
        // One character that is no hex digit among 63 that are.
        string mixed = new string('a', 63) + "G";
        DateTimeOffset now = f.Clock.GetUtcNow();
        RememberedFactorIssue good = Issue(f.Subject, "s", now);

        foreach (
            string text in new[]
            {
                hash.ToUpperInvariant(),
                mixed,
                new string('G', 64),
                hash[..63],
                "",
            }
        )
        {
            Assert.Null(await store.FindAsync(text));
        }
        foreach (
            RememberedFactorIssue bad in new[]
            {
                good with
                {
                    SecretHash = mixed,
                },
                good with
                {
                    ZoneFingerprint = mixed,
                },
            }
        )
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    store.IssueAsync(bad, now)
                );
            Assert.Equal("Authentication.InvalidInput", error.Code);
        }
        Assert.Equal(0, factory.Created);
    }

    [Fact]
    public async Task AGrantThatExpiresAtTheMomentOfAnIssueDoesNotCountAgainstTheCap()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset start = f.Clock.GetUtcNow();
        DateTimeOffset expiry = start.AddHours(1);
        RememberedFactorGrant first = await store.IssueAsync(
            Issue(f.Subject, "a", start, 1, expires: expiry),
            start
        );

        // The first grant is no longer live at its own expiry, so a cap of
        // one evicts nothing.
        RememberedFactorGrant second = await store.IssueAsync(
            Issue(f.Subject, "b", expiry, 1),
            expiry
        );

        Assert.Equal(2, await CountAsync(f));
        Assert.NotNull(await store.FindByIdAsync(first.Id));
        Assert.NotNull(await store.FindByIdAsync(second.Id));
        Assert.DoesNotContain(await RowsAsync(f), row =>
            row.Detail.Kind == "remembered-revoked"
        );
    }

    [Fact]
    public async Task GrantsMadeAtTheSameInstantAreEvictedInTheOrderOfTheirIds()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        for (int i = 0; i < 3; i++)
        {
            await store.IssueAsync(Issue(f.Subject, "t" + i, now, 3), now);
        }
        // The database's own order of the ids, so no provider's way of
        // comparing a Guid is assumed.
        Guid lowest;
        await using (RememberedContext context = f.CreateDbContext())
        {
            lowest = await context
                .Set<RememberedFactorRecord>()
                .OrderBy(row => row.Id)
                .Select(row => row.Id)
                .FirstAsync();
        }

        await store.IssueAsync(Issue(f.Subject, "t3", now, 3), now);

        Assert.Null(await store.FindByIdAsync(lowest));
        Assert.Equal(3, await CountAsync(f));
    }

    [Fact]
    public async Task RevokingEveryGrantSkipsAGrantThatExpiresAtThatInstant()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        DateTimeOffset at = now.AddHours(1);
        RememberedFactorGrant ending = await store.IssueAsync(
            Issue(f.Subject, "ending", now, expires: at),
            now
        );
        RememberedFactorGrant live = await store.IssueAsync(
            Issue(f.Subject, "live", now),
            now
        );

        Assert.Equal(1, await store.RevokeAllAsync(f.Subject, at));

        Assert.Null((await store.FindByIdAsync(ending.Id))!.RevokedAt);
        Assert.Equal(at, (await store.FindByIdAsync(live.Id))!.RevokedAt);
        Assert.Equal(
            """{"count":"1"}""",
            Assert
                .Single(await RowsAsync(f), row =>
                    row.Detail.Change is not null
                )
                .Detail.Change
        );
    }

    [Fact]
    public async Task RevokingEveryGrantOfAnAccountThatIsGoneRevokesNothing()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        EfRememberedFactorStore<RememberedContext> store = StoreOf(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        // A grant row whose account row is gone, as an erasure that ran
        // between the two writes would leave it.
        AuthenticationSubject gone = new("cloud", TestUserIds.Of("gone"));
        var id = Guid.NewGuid();
        await using (RememberedContext context = f.CreateDbContext())
        {
            context.Add(
                new RememberedFactorRecord
                {
                    Id = id,
                    Authority = gone.Authority,
                    UserId = gone.UserId,
                    AccountKey = AuthenticationRules.SubjectKey(gone),
                    SecretHash = AuthenticationRules.Hash(
                        "remembered-factor:gone"
                    ),
                    ZoneId = Zone,
                    ZoneFingerprint = Fingerprint,
                    Method = (int)StrongAuthenticationMethods.Totp,
                    FactorVerifiedUtcTicks = now.UtcTicks,
                    ExpiresUtcTicks = now.AddDays(1).UtcTicks,
                    CreatedUtcTicks = now.UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }

        Assert.Equal(0, await store.RevokeAllAsync(gone, now.AddMinutes(1)));

        Assert.Null((await store.FindByIdAsync(id))!.RevokedAt);
        Assert.Empty(await RowsAsync(f));
    }

    [Fact]
    public async Task EveryAuditRowCarriesTheClientOfTheRequest()
    {
        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await f.InitializeAsync();
        await SeedAsync(f, f.Subject);
        var client = new SessionLoginInformation("agent", "203.0.113.5");
        var observer = new ClientObserver();
        var store = new EfRememberedFactorStore<RememberedContext>(
            f,
            f.StateProtector,
            new FixedClient(client),
            Options.Create(f.AccessOptions),
            [observer],
            f.Clock,
            null,
            Options.Create(f.ChainOptions)
        );
        DateTimeOffset now = f.Clock.GetUtcNow();

        RememberedFactorGrant grant = await store.IssueAsync(
            Issue(f.Subject, "s", now),
            now
        );
        Assert.True(await store.RecordUsedAsync(grant, now.AddMinutes(1)));
        await store.RecordRejectedAsync(
            grant,
            RememberedFactorRejection.Policy,
            now.AddMinutes(2)
        );
        Assert.True(await store.RevokeAsync(grant, now.AddMinutes(3)));
        await store.IssueAsync(
            Issue(f.Subject, "t", now.AddMinutes(4)),
            now.AddMinutes(4)
        );
        Assert.Equal(
            1,
            await store.RevokeAllAsync(f.Subject, now.AddMinutes(5))
        );

        Assert.Equal(
            [
                "Authentication.RememberedFactorIssued",
                "Authentication.RememberedFactorUsed",
                "Authentication.RememberedFactorRejected",
                "Authentication.RememberedFactorRevoked",
                "Authentication.RememberedFactorIssued",
                "Authentication.RememberedFactorRevoked",
            ],
            observer.Events.Select(item => item.EventCode)
        );
        Assert.All(observer.Events, item => Assert.Same(client, item.Client));
    }

    [Fact]
    public async Task TheRecordAndItsMappingFixTheDefaultsAndTheColumns()
    {
        var record = new RememberedFactorRecord();
        Assert.Equal("", record.Authority);
        Assert.Equal("", record.AccountKey);
        Assert.Equal("", record.SecretHash);
        Assert.Null(record.ZoneId);
        Assert.Null(record.ZoneFingerprint);
        Assert.Null(record.RevokedUtcTicks);

        await using AccessChainFixture<RememberedContext> f = Fixture(false);
        await using RememberedContext context = f.CreateDbContext();
        IEntityType entity = context.Model.FindEntityType(
            typeof(RememberedFactorRecord)
        )!;
        Assert.Equal(
            [nameof(RememberedFactorRecord.Id)],
            entity.FindPrimaryKey()!.Properties.Select(item => item.Name)
        );
        Assert.Equal(
            ValueGenerated.Never,
            entity
                .FindProperty(nameof(RememberedFactorRecord.Id))!
                .ValueGenerated
        );
        foreach (
            (string name, int length, bool nullable) in new[]
            {
                (nameof(RememberedFactorRecord.Authority), 128, false),
                (nameof(RememberedFactorRecord.AccountKey), 64, false),
                (nameof(RememberedFactorRecord.SecretHash), 64, false),
                (nameof(RememberedFactorRecord.ZoneId), 64, true),
                (nameof(RememberedFactorRecord.ZoneFingerprint), 64, true),
            }
        )
        {
            IProperty property = entity.FindProperty(name)!;
            Assert.Equal(length, property.GetMaxLength());
            Assert.Equal(nullable, property.IsNullable);
        }
        Assert.Equal(
            [
                ("AccountKey,ExpiresUtcTicks", false),
                ("ExpiresUtcTicks", false),
                ("RevokedUtcTicks", false),
                ("SecretHash", true),
            ],
            entity
                .GetIndexes()
                .Select(index =>
                    (
                        string.Join(
                            ",",
                            index.Properties.Select(item => item.Name)
                        ),
                        index.IsUnique
                    )
                )
                .Order()
        );
    }

    private sealed class UnreachableFactory
        : IDbContextFactory<RememberedContext>
    {
        public int Created { get; private set; }

        public RememberedContext CreateDbContext()
        {
            Created++;
            throw new InvalidOperationException("The database was reached.");
        }
    }

    private sealed class FixedClient(SessionLoginInformation client)
        : IAccessContextAccessor
    {
        public SessionLoginInformation? Current => client;

        public void AddClientReported(SessionLoginInformation information) { }
    }

    private sealed class ClientObserver : IAccessContextObserver
    {
        public List<AccessContextEvent> Events { get; } = [];

        public Task OnAccessAsync(
            AccessContextEvent accessEvent,
            CancellationToken cancellationToken
        )
        {
            lock (Events)
            {
                Events.Add(accessEvent);
            }
            return Task.CompletedTask;
        }
    }
}
