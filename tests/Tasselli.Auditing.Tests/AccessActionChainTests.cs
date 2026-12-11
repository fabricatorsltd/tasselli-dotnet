using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class AccessChainTests
{
    // Written by the 0.33 encoding, before the action detail existed.
    private const string GoldenAccessJson =
        """{"id":"0192f1d2-3c4b-7a00-8000-000000000001","chainId":"Access:default","occurredUtcTicks":638000000000000000,"authorityHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","accountKey":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","eventCode":"Authentication.SessionCreated","actorKey":null,"sessionId":"0192f1d2-3c4b-7a00-8000-000000000002","commitment":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","inspection":null,"contentHash":"5023c9e35b515e98770e605916d2f6922a264056247681c837fdfc94eb4ea2af"}""";

    [Fact]
    public void AnEventWithoutAnActionHashesAndExportsAsBefore()
    {
        AccessAuditContent content = PlainContent();
        string hash = content.ComputeHash();
        Assert.Equal(GoldenAccessHash, hash);
        Assert.Equal(GoldenAccessJson, content.ToJson(hash).GetRawText());
    }

    [Fact]
    public void AnActionEventCommitsEveryDetail()
    {
        AccessActionDetails details = new(
            "project.delete",
            "project",
            new string('d', 64),
            new string('e', 64),
            new string('f', 64),
            null,
            "totp"
        );
        AccessAuditContent content = PlainContent() with { Action = details };
        string hash = content.ComputeHash();
        Assert.NotEqual(GoldenAccessHash, hash);
        JsonElement json = content.ToJson(hash);
        Assert.Equal(
            "totp",
            json.GetProperty("action").GetProperty("method").GetString()
        );
        Assert.Equal(hash, new AccessAuditContentHasher().Compute(json));
        foreach (
            AccessActionDetails changed in new[]
            {
                details with
                {
                    Action = "project.archive",
                },
                details with
                {
                    ResourceKind = null,
                },
                details with
                {
                    TargetDigests = null,
                },
                details with
                {
                    RequestDigest = new string('0', 64),
                },
                details with
                {
                    StateDigest = new string('0', 64),
                },
                details with
                {
                    OperationDigest = new string('0', 64),
                },
                details with
                {
                    Method = null,
                },
            }
        )
        {
            Assert.NotEqual(
                hash,
                (content with { Action = changed }).ComputeHash()
            );
        }
        Assert.Equal("[access action details]", details.ToString());
    }

    [Fact]
    public Task AnActionEventIsSealedAndVerifiedThroughTheIdentityContext() =>
        ActionEventAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnActionEventIsSealedAndVerifiedThroughTheIdentityContext() =>
        ActionEventAsync(postgres: true);

    [Fact]
    public Task TheBackfillChainsAnActionEventWithItsDetail() =>
        BackfillActionAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheBackfillChainsAnActionEventWithItsDetail() =>
        BackfillActionAsync(postgres: true);

    private static async Task ActionEventAsync(bool postgres)
    {
        await using var f = new AccessChainFixture<ActionChainContext>(
            options => new(options),
            postgres,
            true,
            null,
            null
        );
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        Guid session = grant.Session.Id;
        await using ActionChainContext scoped = f.CreateDbContext();
        var store = new EfActionConfirmationStore<ActionChainContext>(
            f,
            scoped,
            Options.Create(new ActionConfirmationStoreOptions()),
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        long version = (
            await scoped
                .Set<AuthenticationAccountRecord>()
                .AsNoTracking()
                .SingleAsync()
        ).SecurityVersion;
        string request = new('a', 64);
        string state = new('b', 64);
        ActionIssueOutcome issued = await store.IssueAsync(
            new(f.Subject, session, null, "project.delete", request, state)
            {
                SecurityVersion = version,
            },
            now
        );
        ActionChallenge challenge = (
            await store.FindChallengeAsync(
                issued.ChallengeId!,
                f.Subject,
                session,
                now
            )
        )!;
        ActionTicket ticket = (
            await store.VerifyAsync(
                challenge,
                new(now, AuthenticationAssurance.Primary, version)
                {
                    Method = "primary",
                },
                now
            )
        )!;
        // The consume's own transaction, which runs under the context's
        // retrying strategy on PostgreSQL.
        await store.ConsumeAsync(
            new(
                ticket.Value,
                f.Subject,
                session,
                null,
                "project.delete",
                [new("project", "p-1")],
                request,
                state
            ),
            now
        );

        await f.SealAsync();
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid, string.Join(",", report.Issues));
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
        Assert.All(items, item =>
        {
            Assert.Equal(AuditSealStatus.Sealed, item.Seal.Status);
            Assert.Equal(item.StoredContentHash, item.RecomputedContentHash);
            Assert.Equal(
                item.StoredContentHash,
                new AccessAuditContentHasher().Compute(item.Content!.Value)
            );
        });
        Assert.Equal(
            [
                "Authentication.ActionConfirmed",
                "Authentication.ActionTicketConsumed",
            ],
            items
                .Where(item =>
                    item.Content!.Value.TryGetProperty("action", out _)
                )
                .Select(item =>
                    item.Content!.Value.GetProperty("eventCode").GetString()
                )
                .Order(StringComparer.Ordinal)
        );
        // Every other event exports exactly as before, with no action member.
        Assert.Contains(items, item =>
            !item.Content!.Value.TryGetProperty("action", out _)
        );

        if (!postgres)
        {
            // A chain context that does not map the detail table recomputes
            // the action events differently: the reason it is required.
            var blind = new EfAccessChainSource<AccessChainContext>(
                new BlindFactory(f.Path)
            );
            AuditVerificationReport tampered =
                await new AuditChainVerifier([]).VerifySourceAsync(
                    blind,
                    "Access:default",
                    f.Signer.PublicKeys
                );
            Assert.False(tampered.IsValid);
        }
    }

    // An action event written before the chain tables were mapped is
    // chained later by the backfill on the identity context.
    private static async Task BackfillActionAsync(bool postgres)
    {
        await using var f = new AccessChainFixture<ActionChainContext>(
            options => new(options),
            postgres,
            true,
            null,
            null
        );
        await f.InitializeAsync();
        var id = Guid.NewGuid();
        await using (ActionChainContext context = f.CreateDbContext())
        {
            context.AddRange(
                new AuthenticationAuditRecord
                {
                    Id = id,
                    AuthorityHash = new string('a', 64),
                    AccountKey = new string('b', 64),
                    EventCode = "Authentication.ActionTicketConsumed",
                    OccurredUtcTicks = f
                        .Clock.GetUtcNow()
                        .AddHours(-2)
                        .UtcTicks,
                },
                new AuthenticationAuditActionRecord
                {
                    AuditId = id,
                    Action = "project.delete",
                    ResourceKind = "project",
                    TargetDigests = new string('c', 64),
                    RequestDigest = new string('d', 64),
                    StateDigest = new string('e', 64),
                    Method = "totp",
                }
            );
            await context.SaveChangesAsync();
        }

        Assert.Equal(1, await f.BackfillAsync());
        AuthenticationAuditChainRecord chain = await f.ChainAsync(id);
        AuthenticationAuditRecord audit = (await f.AuditsAsync()).Single(row =>
            row.Id == id
        );
        await using (ActionChainContext context = f.CreateDbContext())
        {
            AuthenticationAuditActionRecord detail = await context
                .Set<AuthenticationAuditActionRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.AuditId == id);
            Assert.Equal(
                chain.ContentHash,
                EfAccessChainSource<ActionChainContext>.Recompute(
                    audit,
                    chain,
                    null,
                    detail
                )
            );
            Assert.NotEqual(
                chain.ContentHash,
                EfAccessChainSource<ActionChainContext>.Recompute(audit, chain)
            );
        }
        await f.SealAsync();
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid, string.Join(",", report.Issues));
    }

    private static AccessAuditContent PlainContent() =>
        new(
            Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000001"),
            "Access:default",
            638_000_000_000_000_000,
            new string('a', 64),
            new string('b', 64),
            "Authentication.SessionCreated",
            null,
            Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000002"),
            new string('c', 64)
        );

    private sealed class BlindFactory(string path)
        : IDbContextFactory<AccessChainContext>
    {
        public AccessChainContext CreateDbContext() =>
            new(
                new DbContextOptionsBuilder<AccessChainContext>()
                    .UseSqlite(
                        "Data Source="
                            + path
                            + ";Pooling=False;Default Timeout=30"
                    )
                    .Options
            );
    }
}

// The identity context of a host with action confirmation and the access
// chain: it maps the action detail table, so the sealer, export and verify
// recompute what the store wrote.
internal sealed class ActionChainContext(
    DbContextOptions<ActionChainContext> options
) : AccessChainContextBase(options, true)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditActionConfiguration()
        );
    }
}
