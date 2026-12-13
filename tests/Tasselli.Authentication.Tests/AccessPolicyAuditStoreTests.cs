using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The store side of the conditional access audit: the event and detail rows
// it writes, the chain that seals and reads them, the backfill and the start
// check of the mapping.
public sealed class AccessPolicyAuditStoreTests
{
    private static readonly string[] RememberedKinds =
    [
        "remembered-issued",
        "remembered-used",
        "remembered-rejected",
        "remembered-revoked",
    ];

    private static readonly string[] RememberedCodes =
    [
        "Authentication.RememberedFactorIssued",
        "Authentication.RememberedFactorUsed",
        "Authentication.RememberedFactorRejected",
        "Authentication.RememberedFactorRevoked",
    ];

    [Fact]
    public async Task AnAccessEventWritesItsAuditAndDetailRows()
    {
        await using AccessChainFixture<AccessDetailContext> f = Fixture();
        await f.InitializeAsync();
        string account = AuthenticationRules.SubjectKey(f.Subject);
        AccessPolicyDetails details = Evaluated();
        Guid evaluated;
        Guid changed;
        await using (AccessDetailContext context = f.CreateDbContext())
        {
            evaluated = await AddAsync(f, context, account, details);
            changed = await AddAsync(
                f,
                context,
                null,
                Evaluated() with
                {
                    Kind = "zone-changed",
                },
                new Dictionary<string, object?>
                {
                    ["old"] = null,
                    ["new"] = "office",
                }
            );
        }

        Assert.NotEqual(Guid.Empty, evaluated);
        AuthenticationAuditRecord audit = (await f.AuditsAsync()).Single(row =>
            row.Id == evaluated
        );
        Assert.Equal(
            AuthenticationRules.Hash(f.Subject.Authority),
            audit.AuthorityHash
        );
        Assert.Equal(account, audit.AccountKey);
        Assert.Equal("Authentication.AccessEvaluated", audit.EventCode);
        Assert.Equal(f.Clock.GetUtcNow().UtcTicks, audit.OccurredUtcTicks);
        Assert.Equal("actor", audit.ActorKey);
        Assert.Equal(
            "Authentication.NetworkZoneChanged",
            (await f.AuditsAsync()).Single(row => row.Id == changed).EventCode
        );
        await using (AccessDetailContext context = f.CreateDbContext())
        {
            Dictionary<Guid, AuthenticationAuditAccessRecord> rows =
                await context
                    .Set<AuthenticationAuditAccessRecord>()
                    .AsNoTracking()
                    .ToDictionaryAsync(row => row.AuditId);
            Assert.Equal(
                details,
                EfStrongAuthenticationStore<AccessDetailContext>.AccessDetails(
                    rows[evaluated]
                )
            );
            Assert.Equal("zone-changed", rows[changed].Kind);
            Assert.Equal(
                """{"new":"office","old":null}""",
                rows[changed].Change
            );
        }
    }

    [Fact]
    public async Task AnAccessEventNeedsItsDetailTableAndAKnownKind()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await using (AccessChainContext context = f.CreateDbContext())
        {
            InvalidOperationException unmapped =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    f.Store.AddAccessAuditAsync(
                        context,
                        AuthenticationRules.Hash(f.Subject.Authority),
                        null,
                        f.Clock.GetUtcNow(),
                        null,
                        null,
                        null,
                        false,
                        Evaluated(),
                        null,
                        default
                    )
                );
            Assert.Equal(
                "Apply AuthenticationAuditAccessConfiguration to the context.",
                unmapped.Message
            );
        }

        await using AccessChainFixture<AccessDetailContext> g = Fixture();
        await g.InitializeAsync();
        await using AccessDetailContext mapped = g.CreateDbContext();
        ArgumentOutOfRangeException kind =
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                AddAsync(
                    g,
                    mapped,
                    null,
                    Evaluated() with
                    {
                        Kind = "remembered-expired",
                    }
                )
            );
        Assert.Equal("kind", kind.ParamName);
        Assert.StartsWith(
            "Unknown access audit kind.",
            kind.Message,
            StringComparison.Ordinal
        );
        ArgumentException change = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                AddAsync(g, mapped, null, Evaluated() with { Change = "{}" })
        );
        Assert.Equal("details", change.ParamName);
        Assert.StartsWith(
            "Pass the change separately; it is stored canonical.",
            change.Message,
            StringComparison.Ordinal
        );
        Assert.Empty(mapped.ChangeTracker.Entries());
    }

    [Fact]
    public void EveryRememberedFactorKindHasItsOwnEventCode()
    {
        Assert.Equal(
            RememberedCodes,
            RememberedKinds.Select(
                EfStrongAuthenticationStore<AccessDetailContext>.AccessEventCode
            )
        );
    }

    [Fact]
    public async Task AnAccessEventIsReadWithItsDetailAndASealWithoutItsChainRowAlone()
    {
        await using AccessChainFixture<AccessDetailContext> f = Fixture();
        await f.InitializeAsync();
        Guid id;
        await using (AccessDetailContext context = f.CreateDbContext())
        {
            id = await AddAsync(f, context, null, Evaluated());
        }
        await f.SealAsync();

        AuditChainItem item = Assert.Single(await ReadAsync(f));
        Assert.Equal(id, item.Seal.EntryId);
        Assert.NotNull(item.StoredContentHash);
        Assert.Equal(item.StoredContentHash, item.RecomputedContentHash);
        Assert.Equal(
            "evaluated",
            item.Content!.Value.GetProperty("access")
                .GetProperty("kind")
                .GetString()
        );
        Assert.True((await f.VerifyAsync()).IsValid);

        // A chain row deleted by hand: the seal stays, with no content to
        // recompute. The seal's foreign key keeps the event row itself.
        await using (AccessDetailContext context = f.CreateDbContext())
        {
            await context
                .Set<AuthenticationAuditChainRecord>()
                .ExecuteDeleteAsync();
        }
        AuditChainItem sealOnly = Assert.Single(await ReadAsync(f));
        Assert.Equal(id, sealOnly.Seal.EntryId);
        Assert.Null(sealOnly.StoredContentHash);
        Assert.Null(sealOnly.RecomputedContentHash);
        Assert.Null(sealOnly.Content);
    }

    // An access event written before the chain tables were mapped is
    // chained later by the backfill with its detail.
    [Fact]
    public async Task TheBackfillChainsAnAccessEventWithItsDetail()
    {
        await using AccessChainFixture<AccessDetailContext> f = Fixture();
        await f.InitializeAsync();
        var id = Guid.NewGuid();
        await using (AccessDetailContext context = f.CreateDbContext())
        {
            context.AddRange(
                new AuthenticationAuditRecord
                {
                    Id = id,
                    AuthorityHash = new string('a', 64),
                    EventCode = "Authentication.AccessEvaluated",
                    OccurredUtcTicks = f
                        .Clock.GetUtcNow()
                        .AddHours(-2)
                        .UtcTicks,
                },
                new AuthenticationAuditAccessRecord
                {
                    AuditId = id,
                    Kind = "refused-hour",
                    Country = "unknown",
                    HourStartUtcTicks = 1,
                    HourEndUtcTicks = 2,
                    HitCount = 5,
                    OverflowCount = 0,
                }
            );
            await context.SaveChangesAsync();
        }

        Assert.Equal(1, await f.BackfillAsync());
        AuthenticationAuditChainRecord chain = await f.ChainAsync(id);
        AuthenticationAuditRecord audit = (await f.AuditsAsync()).Single(row =>
            row.Id == id
        );
        await using (AccessDetailContext context = f.CreateDbContext())
        {
            AuthenticationAuditAccessRecord detail = await context
                .Set<AuthenticationAuditAccessRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.AuditId == id);
            Assert.Equal(
                chain.ContentHash,
                EfAccessChainSource<AccessDetailContext>.Recompute(
                    audit,
                    chain,
                    access: detail
                )
            );
            Assert.NotEqual(
                chain.ContentHash,
                EfAccessChainSource<AccessDetailContext>.Recompute(audit, chain)
            );
        }
        await f.SealAsync();
        Assert.True((await f.VerifyAsync()).IsValid);
    }

    // Neither the access context nor the access detail is mapped: the
    // backfill reads neither table.
    [Fact]
    public async Task TheBackfillReadsOnlyTheTablesTheContextMaps()
    {
        await using var f = AccessChainFixture.WithoutContext();
        await f.InitializeAsync();
        var id = Guid.NewGuid();
        await using (AccessChainOnlyContext context = f.CreateDbContext())
        {
            context.Add(
                new AuthenticationAuditRecord
                {
                    Id = id,
                    AuthorityHash = new string('a', 64),
                    EventCode = "Authentication.LoginFailed",
                    OccurredUtcTicks = f
                        .Clock.GetUtcNow()
                        .AddHours(-2)
                        .UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }

        Assert.Equal(1, await f.BackfillAsync());
        AuthenticationAuditChainRecord chain = await f.ChainAsync(id);
        Assert.Null(chain.Commitment);
        Assert.Null(chain.SessionId);
    }

    [Fact]
    public async Task TheStartCheckRequiresTheDetailWhereverTheAccessChainIsOn()
    {
        await using var chainOnly = AccessChainFixture.WithContext();
        await using AccessChainFixture<AccessDetailContext> full = Fixture();
        var blind = new EfAccessChainSource<AccessChainContext>(chainOnly);
        var seeing = new EfAccessChainSource<AccessDetailContext>(full);

        // No access chain at all: nothing to check.
        Assert.True(Mapped(new AuditOnlyFactory()));
        Assert.False(Mapped(new AuditOnlyFactory(), blind));
        // The writing context maps the chain but not the detail.
        Assert.False(Mapped(chainOnly));
        Assert.True(Mapped(full));
        Assert.True(Mapped(full, seeing));
        // A chain source of this host reads a context without the detail.
        Assert.False(Mapped(full, blind));
        Assert.False(Mapped(full, seeing, blind));
    }

    [Fact]
    public void TheDetailRecordsStartEmptyAndHideTheirValues()
    {
        var access = new AuthenticationAuditAccessRecord { ZoneId = "office" };
        var source = new AuthenticationAuditAccessSourceRecord
        {
            ExpiresUtcTicks = 1,
        };

        Assert.Equal("", access.Kind);
        Assert.Equal("", source.ProtectedPayload);
        Assert.Equal("[authentication audit access record]", access.ToString());
        Assert.Equal(
            "[authentication audit access source record]",
            source.ToString()
        );
    }

    private static AccessChainFixture<AccessDetailContext> Fixture() =>
        new(options => new(options), false, true, null, null);

    private static async Task<Guid> AddAsync<TContext>(
        AccessChainFixture<TContext> f,
        TContext context,
        string? account,
        AccessPolicyDetails details,
        IReadOnlyDictionary<string, object?>? change = null
    )
        where TContext : DbContext
    {
        Guid id = await f.Store.AddAccessAuditAsync(
            context,
            AuthenticationRules.Hash(f.Subject.Authority),
            account,
            f.Clock.GetUtcNow(),
            null,
            "actor",
            null,
            false,
            details,
            change,
            default
        );
        await context.SaveChangesAsync();
        return id;
    }

    private static async Task<List<AuditChainItem>> ReadAsync<TContext>(
        AccessChainFixture<TContext> f
    )
        where TContext : DbContext
    {
        List<AuditChainItem> items = [];
        await foreach (
            AuditChainItem item in f.Source.ReadSealedAsync(
                "Access:default",
                1,
                long.MaxValue,
                default
            )
        )
        {
            items.Add(item);
        }
        return items;
    }

    private static bool Mapped<TContext>(
        IDbContextFactory<TContext> factory,
        params IAuditChainSource[] chains
    )
        where TContext : DbContext
    {
        var services = new ServiceCollection();
        services.AddSingleton(factory);
        foreach (IAuditChainSource chain in chains)
        {
            services.AddSingleton(chain);
        }
        using ServiceProvider provider = services.BuildServiceProvider();
        return AccessAuditMapping.ChainMapsAccessDetails<TContext>(provider);
    }

    private static AccessPolicyDetails Evaluated() =>
        new(
            "evaluated",
            "Login",
            "Deny",
            "OutsideZone",
            "office-only",
            "unknown",
            "t-1",
            null,
            null,
            null,
            null,
            null,
            null,
            null
        );

    private sealed class AuditOnlyFactory : IDbContextFactory<AuditOnlyContext>
    {
        public AuditOnlyContext CreateDbContext() =>
            new(
                new DbContextOptionsBuilder<AuditOnlyContext>()
                    .UseSqlite("Data Source=:memory:")
                    .Options
            );
    }

    private sealed class AuditOnlyContext(
        DbContextOptions<AuditOnlyContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
    }
}

// An identity context with the access chain, the access detail and its side
// table.
internal sealed class AccessDetailContext(
    DbContextOptions<AccessDetailContext> options
) : AccessChainContextBase(options, true)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditAccessConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditAccessSourceConfiguration()
        );
    }
}
