using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class AccessChainTests
{
    [Fact]
    public void ATaggedHashIsOneTagByteAndTheRawHash()
    {
        string hash = new('a', 64);
        byte[] written = new AuditCanonicalWriter("t")
            .TaggedHash(0x02, hash)
            .ToArray();
        byte[] prefix = new AuditCanonicalWriter("t").ToArray();
        Assert.Equal(prefix.Length + 33, written.Length);
        Assert.Equal(0x02, written[prefix.Length]);
        Assert.Equal(
            Convert.FromHexString(hash),
            written[(prefix.Length + 1)..]
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new AuditCanonicalWriter("t").TaggedHash(0x00, hash)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new AuditCanonicalWriter("t").TaggedHash(0x01, hash)
        );
        Assert.Throws<AuditException>(() =>
            new AuditCanonicalWriter("t").TaggedHash(0x02, "not hex")
        );
    }

    [Fact]
    public void AnAccessDetailEntersTheHashAndTheExportOnlyWhenPresent()
    {
        AccessAuditContent plain = PlainContent();
        AccessActionDetails action = new(
            "project.delete",
            "project",
            new string('d', 64),
            new string('e', 64),
            new string('f', 64),
            null,
            "totp"
        );
        AccessPolicyDetails access = Evaluated();
        string[] hashes =
        [
            plain.ComputeHash(),
            (plain with { Action = action }).ComputeHash(),
            (plain with { Access = access }).ComputeHash(),
            (plain with { Action = action, Access = access }).ComputeHash(),
        ];
        Assert.Equal(GoldenAccessHash, hashes[0]);
        Assert.Equal(hashes.Length, hashes.Distinct().Count());

        Assert.False(plain.ToJson(hashes[0]).TryGetProperty("access", out _));
        Assert.False(
            (plain with { Action = action })
                .ToJson(hashes[1])
                .TryGetProperty("access", out _)
        );
        foreach (
            AccessAuditContent content in new[]
            {
                plain with
                {
                    Access = access,
                },
                plain with
                {
                    Action = action,
                    Access = access,
                },
            }
        )
        {
            string hash = content.ComputeHash();
            JsonElement json = content.ToJson(hash);
            Assert.Equal(
                "evaluated",
                json.GetProperty("access").GetProperty("kind").GetString()
            );
            Assert.Equal(hash, new AccessAuditContentHasher().Compute(json));
            Assert.Equal(access, AccessAuditContent.FromJson(json).Access);
        }
    }

    [Fact]
    public void AnExportWithANullAccessReadsNoDetail()
    {
        AccessAuditContent plain = PlainContent();
        string json = plain.ToJson(plain.ComputeHash()).GetRawText();
        using var nulled = JsonDocument.Parse(
            json[..^1] + ""","access":null}"""
        );

        Assert.Null(AccessAuditContent.FromJson(nulled.RootElement).Access);
        Assert.Equal("[access audit content]", plain.ToString());
    }

    // Pins the digest bytes of every sealed access detail: a field added
    // later must leave this vector unchanged.
    [Fact]
    public void TheAccessDigestOfAFullDetailIsPinned()
    {
        var id = Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000001");
        AccessPolicyDetails details = Evaluated() with
        {
            BlockId = "b-1",
            Country = "ZZ",
            HourStartUtcTicks = 1,
            HourEndUtcTicks = 2,
            HitCount = 3,
            OverflowCount = 4,
            Change = """{"a":"b"}""",
        };

        Assert.Equal(
            "9833926efe169dcaafdc5c49d8b8081a507ca623c04779077819392d33c5a45c",
            details.Digest(id)
        );
        Assert.Equal(
            "e3a7a0c72038f444f71ea2efe9a522f0b928b4dbbc5eb388fc4f0a2d1999d1a4",
            new AccessPolicyDetails(
                "refused-hour",
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null
            ).Digest(id)
        );
    }

    [Fact]
    public void AnAccessDigestCommitsEveryValueAndItsEvent()
    {
        var id = Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000001");
        AccessPolicyDetails details = Evaluated() with
        {
            BlockId = "b-1",
            Country = "ZZ",
            HourStartUtcTicks = 1,
            HourEndUtcTicks = 2,
            HitCount = 3,
            OverflowCount = 4,
            Change = """{"a":"b"}""",
        };
        string digest = details.Digest(id);
        Assert.NotEqual(digest, details.Digest(Guid.NewGuid()));
        foreach (
            AccessPolicyDetails changed in new[]
            {
                details with
                {
                    Kind = "refused-hour",
                },
                details with
                {
                    Point = null,
                },
                details with
                {
                    Outcome = "RequireMultiFactor",
                },
                details with
                {
                    Reason = null,
                },
                details with
                {
                    RuleId = "other",
                },
                details with
                {
                    ZoneId = "office",
                },
                details with
                {
                    TenantId = null,
                },
                details with
                {
                    BlockId = null,
                },
                details with
                {
                    Country = null,
                },
                details with
                {
                    HourStartUtcTicks = null,
                },
                details with
                {
                    HourEndUtcTicks = 3,
                },
                details with
                {
                    HitCount = null,
                },
                details with
                {
                    OverflowCount = 0,
                },
                details with
                {
                    Change = null,
                },
            }
        )
        {
            Assert.NotEqual(digest, changed.Digest(id));
        }
        // A zero count and an absent one never encode alike.
        Assert.NotEqual(
            (details with { HitCount = 0 }).Digest(id),
            (details with { HitCount = null }).Digest(id)
        );
        // Two values shifted between neighbouring columns never collide.
        Assert.NotEqual(
            (
                details with
                {
                    HourStartUtcTicks = null,
                    HourEndUtcTicks = 2,
                }
            ).Digest(id),
            (
                details with
                {
                    HourStartUtcTicks = 2,
                    HourEndUtcTicks = null,
                }
            ).Digest(id)
        );
        Assert.Equal("[access policy details]", details.ToString());
    }

    [Fact]
    public Task AccessEventsAreSealedVerifiedAndExported() =>
        AccessEventsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAccessEventsAreSealedVerifiedAndExported() =>
        AccessEventsAsync(postgres: true);

    [Fact]
    public Task TheBackfillChainsAnAccessEventWithItsDetail() =>
        BackfillAccessAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheBackfillChainsAnAccessEventWithItsDetail() =>
        BackfillAccessAsync(postgres: true);

    [Fact]
    public Task TheLongestZoneReferenceAndRuleIdAreStoredAndVerified() =>
        LongestReferencesAsync(postgres: false);

    // SQLite ignores column widths; PostgreSQL enforces them.
    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheLongestZoneReferenceAndRuleIdAreStoredAndVerified() =>
        LongestReferencesAsync(postgres: true);

    [Fact]
    public async Task AnAccessEventNeedsItsDetailTableAndAKnownKind()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await using AccessChainContext context = f.CreateDbContext();
        InvalidOperationException unmapped =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                AddAccessAsync(f.Store, context, f, null, Evaluated())
            );
        Assert.Contains(
            "AuthenticationAuditAccessConfiguration",
            unmapped.Message,
            StringComparison.Ordinal
        );

        await using var g = new AccessChainFixture<AccessPolicyChainContext>(
            options => new(options),
            false,
            true,
            null,
            null
        );
        await g.InitializeAsync();
        await using AccessPolicyChainContext mapped = g.CreateDbContext();
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            AddAccessAsync(
                g.Store,
                mapped,
                g,
                null,
                Evaluated() with
                {
                    Kind = "remembered-expired",
                }
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            AddAccessAsync(
                g.Store,
                mapped,
                g,
                null,
                Evaluated() with
                {
                    Change = "{}",
                }
            )
        );
        Assert.Empty(mapped.ChangeTracker.Entries());
    }

    [Fact]
    public async Task StartFailsWhenAnAccessChainContextLacksTheAccessDetail()
    {
        await using var f = AccessChainFixture.WithContext();
        await using var g = new AccessChainFixture<AccessPolicyChainContext>(
            options => new(options),
            false,
            true,
            null,
            null
        );

        // The writing context maps the chain but not the detail.
        Assert.Throws<OptionsValidationException>(() => StartCheck(f, null));
        // The writing context maps both, but this host's access chain
        // source reads a context without the detail.
        Assert.Throws<OptionsValidationException>(() =>
            StartCheck(g, new EfAccessChainSource<AccessChainContext>(f))
        );
        StartCheck(g, null);
        StartCheck(g, new EfAccessChainSource<AccessPolicyChainContext>(g));
    }

    private static async Task AccessEventsAsync(bool postgres)
    {
        await using var f = new AccessChainFixture<AccessPolicyChainContext>(
            options => new(options),
            postgres,
            true,
            null,
            new SubjectPartitionResolver()
        );
        await f.InitializeAsync();
        string account = AuthenticationRules.SubjectKey(f.Subject);
        string partition = "Access:p-" + account[..8];
        Guid evaluated;
        Guid hourly;
        Guid changed;
        using (f.BeginRequest("203.0.113.9", "agent"))
        {
            await using AccessPolicyChainContext context = f.CreateDbContext();
            evaluated = await AddAccessAsync(
                f.Store,
                context,
                f,
                account,
                Evaluated(),
                withClient: true
            );
            // A refusal row with no subject: no client data even while a
            // request is in flight, and the partition of a null subject.
            hourly = await AddAccessAsync(
                f.Store,
                context,
                f,
                null,
                new(
                    "refused-hour",
                    "Anonymous",
                    "Deny",
                    "Block",
                    null,
                    null,
                    null,
                    "b-1",
                    null,
                    f.Clock.GetUtcNow().AddHours(-1).UtcTicks,
                    f.Clock.GetUtcNow().UtcTicks,
                    42,
                    3,
                    null
                )
            );
            changed = await AddAccessAsync(
                f.Store,
                context,
                f,
                null,
                new(
                    "zone-changed",
                    null,
                    null,
                    null,
                    null,
                    "office",
                    "t-1",
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null
                ),
                change: new Dictionary<string, object?>
                {
                    ["new"] = new Dictionary<string, object?>
                    {
                        ["networks"] = new List<object?> { "198.51.100.0/24" },
                    },
                    ["author"] = account,
                    ["old"] = null,
                }
            );
            context.Add(
                new AuthenticationAuditAccessSourceRecord
                {
                    AuditId = hourly,
                    ProtectedPayload = "first",
                    ExpiresUtcTicks = f.Clock.GetUtcNow().AddDays(30).UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }

        Assert.Equal(partition, (await f.ChainAsync(evaluated)).ChainId);
        AuthenticationAuditChainRecord hourlyChain = await f.ChainAsync(hourly);
        Assert.Equal("Access:default", hourlyChain.ChainId);
        Assert.Null(hourlyChain.Commitment);
        Assert.NotNull((await f.ChainAsync(evaluated)).Commitment);
        Assert.DoesNotContain(await f.ContextsAsync(), row =>
            row.AuditId == hourly || row.AuditId == changed
        );
        AuthenticationAuditRecord hourlyAudit = (await f.AuditsAsync()).Single(
            row => row.Id == hourly
        );
        Assert.Null(hourlyAudit.AccountKey);
        Assert.Null(hourlyAudit.ActorKey);
        Assert.Equal("Authentication.AccessEvaluated", hourlyAudit.EventCode);

        // The side table is outside the hash: changing or deleting it
        // leaves every recomputed hash as sealed.
        await using (AccessPolicyChainContext context = f.CreateDbContext())
        {
            await context
                .Set<AuthenticationAuditAccessSourceRecord>()
                .ExecuteUpdateAsync(row =>
                    row.SetProperty(source => source.ProtectedPayload, "second")
                );
        }

        foreach (string chainId in new[] { partition, "Access:default" })
        {
            await f.SealAsync(chainId);
            AuditVerificationReport report = await f.VerifyAsync(chainId);
            Assert.True(report.IsValid, string.Join(",", report.Issues));
        }
        List<AuditChainItem> items = [];
        foreach (string chainId in new[] { partition, "Access:default" })
        {
            await foreach (
                AuditChainItem item in f.Source.ReadSealedAsync(
                    chainId,
                    1,
                    long.MaxValue,
                    default
                )
            )
            {
                items.Add(item);
            }
        }
        Assert.Equal(3, items.Count);
        Assert.All(items, item =>
        {
            Assert.Equal(AuditSealStatus.Sealed, item.Seal.Status);
            Assert.Equal(item.StoredContentHash, item.RecomputedContentHash);
            // The export round trip: the exported content recomputes the
            // stored hash.
            Assert.Equal(
                item.StoredContentHash,
                new AccessAuditContentHasher().Compute(item.Content!.Value)
            );
            Assert.DoesNotContain(
                "203.0.113.9",
                item.Content!.Value.GetRawText(),
                StringComparison.Ordinal
            );
        });
        JsonElement zone = items
            .Single(item => item.Seal.EntryId == changed)
            .Content!.Value.GetProperty("access");
        Assert.Equal(
            """{"author":"""
                + JsonSerializer.Serialize(account)
                + ""","new":{"networks":["198.51.100.0/24"]},"old":null}""",
            zone.GetProperty("change").GetString()
        );
        JsonElement refusal = items
            .Single(item => item.Seal.EntryId == hourly)
            .Content!.Value.GetProperty("access");
        Assert.Equal(42, refusal.GetProperty("hitCount").GetInt64());
        Assert.Equal(3, refusal.GetProperty("overflowCount").GetInt64());

        await using (AccessPolicyChainContext context = f.CreateDbContext())
        {
            await context
                .Set<AuthenticationAuditAccessSourceRecord>()
                .ExecuteDeleteAsync();
        }
        Assert.True((await f.VerifyAsync("Access:default")).IsValid);

        if (!postgres)
        {
            // A chain context without the detail table recomputes the access
            // events differently: the reason the start check requires it.
            var blind = new EfAccessChainSource<AccessChainContext>(
                new BlindFactory(f.Path)
            );
            foreach (string chainId in new[] { partition, "Access:default" })
            {
                Assert.False(
                    (
                        await new AuditChainVerifier([]).VerifySourceAsync(
                            blind,
                            chainId,
                            f.Signer.PublicKeys
                        )
                    ).IsValid
                );
            }
        }

        // An edited detail no longer matches its seal.
        await using (AccessPolicyChainContext context = f.CreateDbContext())
        {
            await context
                .Set<AuthenticationAuditAccessRecord>()
                .Where(row => row.AuditId == hourly)
                .ExecuteUpdateAsync(row =>
                    row.SetProperty(access => access.HitCount, 1)
                );
        }
        Assert.False((await f.VerifyAsync("Access:default")).IsValid);
    }

    // A tenant deny zone at the widest tenant id and zone id: the zone
    // reference t:{tenantId}:{id} and the rule id "deny:" and the zone id.
    private static async Task LongestReferencesAsync(bool postgres)
    {
        await using var f = new AccessChainFixture<AccessPolicyChainContext>(
            options => new(options),
            postgres,
            true,
            null,
            null
        );
        await f.InitializeAsync();
        string tenant = new('t', 128);
        string zone = new('z', 64);
        AccessPolicyDetails details = Evaluated() with
        {
            Point = "TenantEntry",
            Outcome = "Deny",
            Reason = "Rule",
            RuleId = "deny:" + zone,
            ZoneId = "t:" + tenant + ":" + zone,
            TenantId = tenant,
            BlockId = new string('b', 64),
            Country = "unresolved",
        };
        Assert.Equal(195, details.ZoneId!.Length);
        Guid id;
        await using (AccessPolicyChainContext context = f.CreateDbContext())
        {
            id = await AddAccessAsync(f.Store, context, f, null, details);
        }

        await using (AccessPolicyChainContext context = f.CreateDbContext())
        {
            AuthenticationAuditAccessRecord row = await context
                .Set<AuthenticationAuditAccessRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.AuditId == id);
            Assert.Equal(
                details,
                EfStrongAuthenticationStore<AccessPolicyChainContext>.AccessDetails(
                    row
                )
            );
        }
        await f.SealAsync();
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid, string.Join(",", report.Issues));
    }

    // An access event written before the chain tables were mapped is
    // chained later by the backfill on the identity context.
    private static async Task BackfillAccessAsync(bool postgres)
    {
        await using var f = new AccessChainFixture<AccessPolicyChainContext>(
            options => new(options),
            postgres,
            true,
            null,
            null
        );
        await f.InitializeAsync();
        var id = Guid.NewGuid();
        await using (AccessPolicyChainContext context = f.CreateDbContext())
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
        await using (AccessPolicyChainContext context = f.CreateDbContext())
        {
            AuthenticationAuditAccessRecord detail = await context
                .Set<AuthenticationAuditAccessRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.AuditId == id);
            Assert.Equal(
                chain.ContentHash,
                EfAccessChainSource<AccessPolicyChainContext>.Recompute(
                    audit,
                    chain,
                    access: detail
                )
            );
            Assert.NotEqual(
                chain.ContentHash,
                EfAccessChainSource<AccessPolicyChainContext>.Recompute(
                    audit,
                    chain
                )
            );
        }
        await f.SealAsync();
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid, string.Join(",", report.Issues));
    }

    private static async Task<Guid> AddAccessAsync<TContext>(
        EfStrongAuthenticationStore<TContext> store,
        TContext context,
        AccessChainFixture<TContext> f,
        string? account,
        AccessPolicyDetails details,
        bool withClient = false,
        IReadOnlyDictionary<string, object?>? change = null
    )
        where TContext : DbContext
    {
        Guid id = await store.AddAccessAuditAsync(
            context,
            AuthenticationRules.Hash(f.Subject.Authority),
            account,
            f.Clock.GetUtcNow(),
            null,
            null,
            null,
            withClient,
            details,
            change,
            default
        );
        await context.SaveChangesAsync();
        return id;
    }

    // A registration that writes access events through TContext, with or
    // without an access chain source over another context on this host.
    private static void StartCheck<TContext>(
        IDbContextFactory<TContext> factory,
        IAuditChainSource? chain
    )
        where TContext : DbContext
    {
        var services = new ServiceCollection();
        services.AddSingleton(factory);
        if (chain is not null)
        {
            services.AddSingleton(chain);
        }
        services
            .AddOptions<AccessChainOptions>()
            .Validate<IServiceProvider>(
                (_, provider) =>
                    AccessAuditMapping.ChainMapsAccessDetails<TContext>(
                        provider
                    ),
                "Map the access detail."
            )
            .ValidateOnStart();
        using ServiceProvider provider = services.BuildServiceProvider();
        _ = provider.GetRequiredService<IOptions<AccessChainOptions>>().Value;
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
}

// The identity context of a host with conditional access and the access
// chain: it maps the access detail and its side table, so the sealer,
// export and verify recompute what the store wrote.
internal sealed class AccessPolicyChainContext(
    DbContextOptions<AccessPolicyChainContext> options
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
