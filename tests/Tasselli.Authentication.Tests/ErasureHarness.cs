using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

internal sealed class TestGate(
    Func<SubjectErasureClaim?> answer,
    Func<Task>? wait = null
) : ISubjectErasureGate
{
    public List<(AuthenticationSubject, Guid)> Calls { get; } = [];

    public async Task<SubjectErasureClaim?> FindClaimAsync(
        AuthenticationSubject subject,
        Guid erasureId,
        CancellationToken cancellationToken
    )
    {
        Calls.Add((subject, erasureId));
        if (wait is not null)
        {
            await wait();
        }
        return answer();
    }
}

internal sealed record ErasureSeed(
    int Sessions,
    int Tokens,
    int Challenges,
    int Limits,
    int AccessContext,
    int AuditRows
)
{
    public int ActionConfirmations { get; init; }

    public int RememberedFactors { get; init; }

    // The runtime blocks the erased subject wrote, under its account key and
    // under an actor key the request names.
    public int BlockAuthors { get; init; }
}

// Every identity table the erasure touches, the access chain and the
// tables it must keep.
internal sealed class ErasureContext(DbContextOptions<ErasureContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationCredentialConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationChallengeConfiguration()
        );
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationPasswordConfiguration()
        );
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new InteractiveSessionTokenConfiguration()
        );
        modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration());
        modelBuilder.ApplyConfiguration(new OidcLoginIntentConfiguration());
        modelBuilder.ApplyConfiguration(new ExternalLoginIntentConfiguration());
        modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccessContextConfiguration()
        );
        modelBuilder.ApplyTasselliAccessChainTables();
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditInspectionConfiguration()
        );
        modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditActionConfiguration()
        );
        modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
        modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration());
        modelBuilder.ApplyConfiguration(new ProviderGrantConfiguration());
    }
}

internal sealed class ErasureHarness : IAsyncDisposable
{
    public AccessChainFixture<ErasureContext> F { get; }

    public AuthenticationSubject A => F.Subject;

    public AuthenticationSubject B { get; } =
        new("cloud", TestUserIds.Of("user-2"));

    public string KeyA { get; }

    public string KeyB { get; }

    public ActionLimiterOptions Limits { get; } =
        new()
        {
            PartitionKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)],
        };

    private ErasureHarness(bool postgres, IAuditPartitionResolver? resolver)
    {
        F = new AccessChainFixture<ErasureContext>(
            options => new(options),
            postgres,
            true,
            null,
            resolver
        );
        KeyA = AuthenticationRules.SubjectKey(A);
        KeyB = AuthenticationRules.SubjectKey(B);
    }

    public static async Task<ErasureHarness> CreateAsync(
        bool postgres,
        IAuditPartitionResolver? resolver = null
    )
    {
        var harness = new ErasureHarness(postgres, resolver);
        await harness.F.InitializeAsync();
        return harness;
    }

    public SubjectEraser Eraser(
        ISubjectErasureGate? gate = null,
        IDecoyCatalog? catalog = null,
        ISecuritySignalWriter? signals = null,
        ISubjectErasureStore[]? stores = null,
        ISubjectErasureParticipant[]? participants = null,
        SubjectErasureOptions? options = null,
        IServiceProvider? services = null
    ) =>
        new(
            new EfIdentityErasure<ErasureContext>(
                F.Store,
                Options.Create(Limits),
                Options.Create(new PasswordCredentialOptions()),
                Options.Create(new TasselliIdentityOptions()),
                services ?? new ServiceCollection().BuildServiceProvider()
            ),
            stores ?? [],
            participants ?? [],
            Options.Create(options ?? new SubjectErasureOptions()),
            F.Clock,
            gate,
            catalog,
            signals
        );

    // A logs in (account, session, tokens, audit rows with access context
    // and chain rows) and is seeded in every other table; B is seeded in
    // the same tables and A holds an impersonation session on B's account.
    public async Task<ErasureSeed> SeedAsync()
    {
        using (F.BeginRequest("198.51.100.7", "agent"))
        {
            await F.LoginAsync();
        }
        await F.Store.RecordLoginFailureAsync(
            "cloud",
            B,
            "Authentication.EmailLinkRejected",
            F.Clock.GetUtcNow(),
            default
        );
        long now = F.Clock.GetUtcNow().UtcTicks;
        long later = F.Clock.GetUtcNow().AddMinutes(10).UtcTicks;
        await AddAccountAsync(KeyB);
        await using (ErasureContext context = F.CreateDbContext())
        {
            foreach (string key in new[] { KeyA, KeyB })
            {
                context.Add(
                    new AuthenticationPasswordRecord
                    {
                        AccountKey = key,
                        ProtectedHash = "hash-" + key[..8],
                        UpdatedUtcTicks = now,
                    }
                );
                context.Add(
                    new AuthenticationCredentialRecord
                    {
                        AuthorityHash = AuthenticationRules.Hash("cloud"),
                        CredentialHash = AuthenticationRules.Hash(
                            "cred-" + key
                        ),
                        AccountKey = key,
                    }
                );
                context.Add(
                    new LoginContinuationRecord
                    {
                        Id = Guid.NewGuid(),
                        TokenHash = AuthenticationRules.Hash("cont-" + key),
                        AccountKey = key,
                        BindingHash = AuthenticationRules.Hash("binding"),
                        CreatedUtcTicks = now,
                        ExpiresUtcTicks = later,
                        ProtectedPayload = "payload",
                    }
                );
                // Reauthentication intents carry the subject's key.
                context.Add(
                    new OidcLoginIntentRecord
                    {
                        Id = "oidc-" + key[..8],
                        ProviderId = "google",
                        BrowserBindingHash = "browser",
                        AccountKey = key,
                        CreatedUtcTicks = now,
                        ExpiresUtcTicks = later,
                        Context = "{}",
                    }
                );
                context.Add(
                    new ExternalLoginIntentRecord
                    {
                        Id = "external-" + key[..8],
                        TenantId = "tenant",
                        ProviderId = "provider",
                        DriverId = "driver",
                        ClientNamespace = "client",
                        Revision = "1",
                        Fingerprint = "fingerprint",
                        BrowserBindingHash = "browser",
                        AccountKey = key,
                        CreatedUtcTicks = now,
                        ExpiresUtcTicks = later,
                        Context = "{}",
                    }
                );
            }
            var bSession = Guid.NewGuid();
            var impersonation = Guid.NewGuid();
            context.AddRange(
                Session(bSession, KeyB, null, now, later),
                Session(impersonation, KeyB, KeyA, now, later),
                Token(bSession, "b-refresh", later),
                Token(impersonation, "imp-refresh", later)
            );
            foreach (
                (AuthenticationSubject subject, bool consumed) in new[]
                {
                    (A, false),
                    (A, true),
                    (B, false),
                }
            )
            {
                context.Add(
                    new OneTimeIntentRecord
                    {
                        Id = Guid.NewGuid(),
                        Purpose = "password-reset",
                        Authority = subject.Authority,
                        UserId = subject.UserId.ToString("D"),
                        TokenHash = AuthenticationRules.Hash(
                            Guid.NewGuid().ToString()
                        ),
                        CreatedUtcTicks = now,
                        ExpiresUtcTicks = later,
                        ConsumedUtcTicks = consumed ? now : null,
                    }
                );
            }
            foreach (string digest in Digests(KeyA, "a@example.invalid"))
            {
                context.Add(Limit(digest, later));
            }
            foreach (string digest in Digests(KeyB, "b@example.invalid"))
            {
                context.Add(Limit(digest, later));
            }
            context.Add(Limit(PairDigest(), later));
            foreach (string key in new[] { KeyA, KeyA, KeyB })
            {
                context.Add(Confirmation(key, now, later));
            }
            foreach (
                (AuthenticationSubject subject, string key) in new[]
                {
                    (A, KeyA),
                    (A, KeyA),
                    (B, KeyB),
                }
            )
            {
                context.Add(Remembered(subject, key, now, later));
            }
            // Runtime blocks: two written by A, one by A's staff actor key,
            // one by B and one with no author; and a tenant zone.
            foreach (
                (string id, string? author) in new (string, string?)[]
                {
                    ("a-one", KeyA),
                    ("a-two", KeyA),
                    ("a-staff", "staff-a"),
                    ("b-one", KeyB),
                    ("nobody", null),
                }
            )
            {
                context.Add(Block(id, author, now, later));
            }
            context.Add(
                new NetworkZoneRecord
                {
                    AuthorityHash = AuthenticationRules.Hash("cloud"),
                    TenantId = "tenant",
                    Kind = "zone",
                    ZoneId = "office",
                    DisplayName = "Office",
                    Networks = "[\"203.0.113.0/24\"]",
                    Version = 1,
                    UpdatedUtcTicks = now,
                }
            );
            // An action event of A and its detail row, which the erasure keeps.
            var actionEvent = Guid.NewGuid();
            context.AddRange(
                new AuthenticationAuditRecord
                {
                    Id = actionEvent,
                    AuthorityHash = AuthenticationRules.Hash("cloud"),
                    AccountKey = KeyA,
                    EventCode = "Authentication.ActionConfirmed",
                    OccurredUtcTicks = now,
                },
                new AuthenticationAuditActionRecord
                {
                    AuditId = actionEvent,
                    Action = "project.delete",
                    RequestDigest = new string('1', 64),
                    StateDigest = new string('2', 64),
                }
            );
            foreach (string owner in new[] { "staff-a", "staff-b" })
            {
                context.Add(
                    new AuthenticationAccessContextRecord
                    {
                        AuditId = Guid.NewGuid(),
                        AccountKey = owner,
                        OccurredUtcTicks = now,
                        ProtectedContext = "context",
                        Commitment = new string('0', 64),
                        ExpiresUtcTicks = later,
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        foreach (AuthenticationSubject subject in new[] { A, B, A })
        {
            await F.Store.CreateChallengeAsync(Challenge(subject), default);
        }
        await F.Store.CreateChallengeAsync(Challenge(null), default);
        await using ErasureContext count = F.CreateDbContext();
        Guid[] sessions = await count
            .Set<InteractiveSessionRecord>()
            .Where(row => row.AccountKey == KeyA || row.ActorAccountKey == KeyA)
            .Select(row => row.Id)
            .ToArrayAsync();
        return new(
            sessions.Length,
            await count
                .Set<InteractiveSessionTokenRecord>()
                .CountAsync(row => sessions.Contains(row.SessionId)),
            await ChallengesOfAsync(A),
            Digests(KeyA, "a@example.invalid").Length,
            await count
                .Set<AuthenticationAccessContextRecord>()
                .CountAsync(row =>
                    row.AccountKey == KeyA || row.AccountKey == "staff-a"
                ),
            await AuditRowsAsync(KeyA)
        )
        {
            ActionConfirmations = 2,
            RememberedFactors = 2,
            BlockAuthors = 3,
        };
    }

    public static NetworkZoneRecord Block(
        string id,
        string? author,
        long now,
        long later
    ) =>
        new()
        {
            AuthorityHash = AuthenticationRules.Hash("cloud"),
            TenantId = "",
            Kind = "block",
            ZoneId = id,
            Networks = "[\"203.0.113.7\"]",
            Reason = "seeded",
            AuthorKey = author,
            ExpiresUtcTicks = later,
            Version = 1,
            UpdatedUtcTicks = now,
        };

    public async Task<Dictionary<string, string?>> BlockAuthorsAsync()
    {
        await using ErasureContext context = F.CreateDbContext();
        return await context
            .Set<NetworkZoneRecord>()
            .AsNoTracking()
            .Where(row => row.Kind == "block")
            .ToDictionaryAsync(row => row.ZoneId, row => row.AuthorKey);
    }

    public async Task<long> BlockVersionAsync(string id)
    {
        await using ErasureContext context = F.CreateDbContext();
        return await context
            .Set<NetworkZoneRecord>()
            .Where(row => row.Kind == "block" && row.ZoneId == id)
            .Select(row => row.Version)
            .SingleAsync();
    }

    public static ActionConfirmationRecord Confirmation(
        string key,
        long now,
        long later
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            AuthorityHash = AuthenticationRules.Hash("cloud"),
            AccountKey = key,
            SessionId = Guid.NewGuid(),
            Action = "project.delete",
            RequestDigest = new string('1', 64),
            StateDigest = new string('2', 64),
            CreatedUtcTicks = now,
            ChallengeExpiresUtcTicks = later,
        };

    public static RememberedFactorRecord Remembered(
        AuthenticationSubject subject,
        string key,
        long now,
        long later
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            Authority = subject.Authority,
            UserId = subject.UserId,
            AccountKey = key,
            SecretHash = AuthenticationRules.Hash(Guid.NewGuid().ToString()),
            ZoneId = "office",
            ZoneFingerprint = new string('f', 64),
            Method = (int)StrongAuthenticationMethods.Totp,
            FactorVerifiedUtcTicks = now,
            ExpiresUtcTicks = later,
            SecurityVersion = 1,
            CredentialVersion = 1,
            CreatedUtcTicks = now,
        };

    public async Task<int> ActionDetailRowsAsync(string key)
    {
        await using ErasureContext context = F.CreateDbContext();
        IQueryable<AuthenticationAuditRecord> audits = context
            .Set<AuthenticationAuditRecord>()
            .Where(row => row.AccountKey == key);
        return await context
            .Set<AuthenticationAuditActionRecord>()
            .CountAsync(row => audits.Any(audit => audit.Id == row.AuditId));
    }

    public async Task AddAccountAsync(string key)
    {
        await using ErasureContext context = F.CreateDbContext();
        context.Add(
            new AuthenticationAccountRecord
            {
                Key = key,
                ProtectedPayload = "payload-" + key[..8],
            }
        );
        await context.SaveChangesAsync();
    }

    public async Task AssertNothingOfAAsync()
    {
        await using ErasureContext context = F.CreateDbContext();
        Assert.False(
            await context
                .Set<AuthenticationAccountRecord>()
                .AnyAsync(row => row.Key == KeyA)
        );
        Assert.False(
            await context
                .Set<InteractiveSessionRecord>()
                .AnyAsync(row =>
                    row.AccountKey == KeyA || row.ActorAccountKey == KeyA
                )
        );
        Assert.False(
            await context
                .Set<AuthenticationPasswordRecord>()
                .AnyAsync(row => row.AccountKey == KeyA)
        );
        Assert.False(
            await context
                .Set<AuthenticationCredentialRecord>()
                .AnyAsync(row => row.AccountKey == KeyA)
        );
        Assert.False(
            await context
                .Set<LoginContinuationRecord>()
                .AnyAsync(row => row.AccountKey == KeyA)
        );
        string userId = A.UserId.ToString("D");
        Assert.False(
            await context
                .Set<OneTimeIntentRecord>()
                .AnyAsync(row => row.UserId == userId)
        );
        string[] digests = Digests(KeyA, "a@example.invalid");
        Assert.False(
            await context
                .Set<ActionLimitRecord>()
                .AnyAsync(row => digests.Contains(row.KeyHash))
        );
        Assert.False(
            await context
                .Set<AuthenticationAccessContextRecord>()
                .AnyAsync(row =>
                    row.AccountKey == KeyA || row.AccountKey == "staff-a"
                )
        );
        Assert.False(
            await context
                .Set<ActionConfirmationRecord>()
                .AnyAsync(row => row.AccountKey == KeyA)
        );
        Assert.False(
            await context
                .Set<RememberedFactorRecord>()
                .AnyAsync(row => row.AccountKey == KeyA)
        );
        // The blocks stay; only the author keys of the subject are gone.
        Assert.Equal(
            5,
            await context
                .Set<NetworkZoneRecord>()
                .CountAsync(row => row.Kind == "block")
        );
        Assert.False(
            await context
                .Set<NetworkZoneRecord>()
                .AnyAsync(row =>
                    row.AuthorKey == KeyA || row.AuthorKey == "staff-a"
                )
        );
        Assert.Equal(0, await ChallengesOfAsync(A));
    }

    // Every row that belongs to B, serialized, so the test can assert it is
    // byte-identical after A's erasure.
    public async Task<string> OtherSubjectSnapshotAsync()
    {
        await using ErasureContext context = F.CreateDbContext();
        string userId = B.UserId.ToString("D");
        string[] digests = Digests(KeyB, "b@example.invalid");
        object[] rows =
        [
            await context
                .Set<AuthenticationAccountRecord>()
                .AsNoTracking()
                .Where(row => row.Key == KeyB)
                .ToListAsync(),
            await context
                .Set<InteractiveSessionRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.AccountKey == KeyB && row.ActorAccountKey == null
                )
                .OrderBy(row => row.Id)
                .ToListAsync(),
            await context
                .Set<AuthenticationPasswordRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == KeyB)
                .ToListAsync(),
            await context
                .Set<AuthenticationCredentialRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == KeyB)
                .ToListAsync(),
            await context
                .Set<LoginContinuationRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == KeyB)
                .ToListAsync(),
            await context
                .Set<OidcLoginIntentRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == KeyB)
                .ToListAsync(),
            await context
                .Set<ExternalLoginIntentRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == KeyB)
                .ToListAsync(),
            await context
                .Set<OneTimeIntentRecord>()
                .AsNoTracking()
                .Where(row => row.UserId == userId)
                .ToListAsync(),
            await context
                .Set<ActionLimitRecord>()
                .AsNoTracking()
                .Where(row => digests.Contains(row.KeyHash))
                .OrderBy(row => row.KeyHash)
                .ToListAsync(),
            await context
                .Set<AuthenticationAccessContextRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == "staff-b")
                .ToListAsync(),
            await context
                .Set<ActionConfirmationRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == KeyB)
                .OrderBy(row => row.Id)
                .ToListAsync(),
            await context
                .Set<RememberedFactorRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == KeyB)
                .OrderBy(row => row.Id)
                .ToListAsync(),
            await context
                .Set<NetworkZoneRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.AuthorKey == KeyB
                    || row.ZoneId == "nobody"
                    || row.Kind != "block"
                )
                .OrderBy(row => row.ZoneId)
                .ToListAsync(),
            await context
                .Set<AuthenticationAuditRecord>()
                .AsNoTracking()
                .Where(row => row.AccountKey == KeyB)
                .OrderBy(row => row.Id)
                .ToListAsync(),
            await ChallengesOfAsync(B),
        ];
        return JsonSerializer.Serialize(rows);
    }

    // Every row of every table, serialized.
    public async Task<string> SnapshotAsync(bool withAudit = true)
    {
        await using ErasureContext context = F.CreateDbContext();
        List<object> rows =
        [
            await All<AuthenticationAccountRecord>(context, row => row.Key),
            await All<AuthenticationCredentialRecord>(context, row =>
                row.CredentialHash
            ),
            await All<AuthenticationChallengeRecord>(context, row => row.Key),
            await All<AuthenticationPasswordRecord>(context, row =>
                row.AccountKey
            ),
            await All<InteractiveSessionRecord>(context, row => row.Id),
            await All<InteractiveSessionTokenRecord>(context, row => row.Hash),
            await All<LoginContinuationRecord>(context, row => row.Id),
            await All<OneTimeIntentRecord>(context, row => row.Id),
            await All<ActionLimitRecord>(context, row => row.KeyHash),
            await All<AuthenticationAccessContextRecord>(context, row =>
                row.AuditId
            ),
            await All<ActionConfirmationRecord>(context, row => row.Id),
            await All<RememberedFactorRecord>(context, row => row.Id),
            await All<NetworkZoneRecord>(context, row => row.ZoneId),
        ];
        if (withAudit)
        {
            rows.Add(
                await All<AuthenticationAuditRecord>(context, row => row.Id)
            );
            rows.Add(
                await All<AuthenticationAuditChainRecord>(context, row =>
                    row.AuditId
                )
            );
            rows.Add(
                await All<AuthenticationAuditActionRecord>(context, row =>
                    row.AuditId
                )
            );
        }
        return JsonSerializer.Serialize(rows);
    }

    public async Task<int> AccountRowsAsync(string key)
    {
        await using ErasureContext context = F.CreateDbContext();
        return await context
            .Set<AuthenticationAccountRecord>()
            .CountAsync(row => row.Key == key);
    }

    public async Task<int> AuditRowsAsync(string key)
    {
        await using ErasureContext context = F.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.AccountKey == key);
    }

    public async Task<int> ErasureEventsAsync()
    {
        await using ErasureContext context = F.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == "Authentication.SubjectErased");
    }

    public async Task<AuthenticationAuditRecord> EventAsync(Guid id)
    {
        await using ErasureContext context = F.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.Id == id);
    }

    // Rows of the password.login.name family for one login text, under
    // every window configured now.
    public async Task AddLoginLimitsAsync(string login)
    {
        long later = F.Clock.GetUtcNow().AddMinutes(10).UtcTicks;
        await using ErasureContext context = F.CreateDbContext();
        foreach (string digest in LoginDigests(login))
        {
            context.Add(Limit(digest, later));
        }
        await context.SaveChangesAsync();
    }

    public async Task<int> LoginLimitRowsAsync(string login)
    {
        string[] digests = LoginDigests(login);
        await using ErasureContext context = F.CreateDbContext();
        return await context
            .Set<ActionLimitRecord>()
            .CountAsync(row => digests.Contains(row.KeyHash));
    }

    public async Task<bool> PairRowExistsAsync()
    {
        await using ErasureContext context = F.CreateDbContext();
        string pair = PairDigest();
        return await context
            .Set<ActionLimitRecord>()
            .AnyAsync(row => row.KeyHash == pair);
    }

    // Challenges whose decrypted subject is the given one.
    public async Task<int> ChallengesOfAsync(AuthenticationSubject subject)
    {
        await using ErasureContext context = F.CreateDbContext();
        int count = 0;
        foreach (
            AuthenticationChallengeRecord row in await context
                .Set<AuthenticationChallengeRecord>()
                .AsNoTracking()
                .ToListAsync()
        )
        {
            try
            {
                AuthenticationChallenge? challenge =
                    JsonSerializer.Deserialize<AuthenticationChallenge>(
                        F.StateProtector.Unprotect(
                            "challenge:" + row.Key,
                            row.ProtectedPayload
                        )
                    );
                if (challenge?.Subject == subject)
                {
                    count++;
                }
            }
            catch (Exception error)
                when (error
                        is System.Security.Cryptography.CryptographicException
                            or JsonException
                )
            {
                // Unreadable rows belong to no subject.
            }
        }
        return count;
    }

    public async ValueTask DisposeAsync() => await F.DisposeAsync();

    private string[] Digests(string key, string login)
    {
        string partition = AuthenticationRules.Hash(login.ToUpperInvariant());
        var passwords = new PasswordCredentialOptions();
        var identity = new TasselliIdentityOptions();
        byte[] secret = [.. Limits.PartitionKey];
        return
        [
            .. passwords.ReauthSubjectLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    secret,
                    "password.reauth",
                    l.Window.Ticks,
                    key
                )
            ),
            .. identity.SecondFactorSubjectLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    secret,
                    "mfa.login.subject",
                    l.Window.Ticks,
                    key
                )
            ),
            .. identity.SecondFactorSubjectLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    secret,
                    "mfa.step-up.subject",
                    l.Window.Ticks,
                    key
                )
            ),
            .. passwords.ResetAccountLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    secret,
                    "password.reset.account",
                    l.Window.Ticks,
                    key
                )
            ),
            ActionLimitDigest.KeyHash(
                secret,
                "factor.rename.subject",
                identity.FactorRenameLimit.Window.Ticks,
                key
            ),
            ActionLimitDigest.KeyHash(
                secret,
                AccessLimitOptions.ZoneTestKey,
                new AccessLimitOptions().ZoneTestLimit.Window.Ticks,
                key
            ),
            .. identity.EmailLink.AccountLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    secret,
                    "email-link.account",
                    l.Window.Ticks,
                    key
                )
            ),
            .. passwords.LoginNameLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    secret,
                    "password.login.name",
                    l.Window.Ticks,
                    partition
                )
            ),
            .. new[]
            {
                key,
                AuthenticationRules.Hash("absent:" + partition),
            }.SelectMany(account =>
                passwords.LoginNameLimits.Select(l =>
                    ActionLimitDigest.KeyHash(
                        secret,
                        "password.login.account",
                        l.Window.Ticks,
                        account
                    )
                )
            ),
            .. passwords.ResetLoginLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    secret,
                    "password.reset.login",
                    l.Window.Ticks,
                    partition
                )
            ),
            .. identity.EmailLink.LoginLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    secret,
                    "email-link.login",
                    l.Window.Ticks,
                    partition
                )
            ),
        ];
    }

    private string[] LoginDigests(string login) =>
        [
            .. new PasswordCredentialOptions().LoginNameLimits.Select(l =>
                ActionLimitDigest.KeyHash(
                    [.. Limits.PartitionKey],
                    "password.login.name",
                    l.Window.Ticks,
                    AuthenticationRules.Hash(login.ToUpperInvariant())
                )
            ),
        ];

    private string PairDigest() =>
        ActionLimitDigest.KeyHash(
            [.. Limits.PartitionKey],
            "password.login.pair",
            new PasswordCredentialOptions().LoginPairLimit.Window.Ticks,
            AuthenticationRules.Hash(
                AuthenticationRules.Hash("A@EXAMPLE.INVALID")
                    + "\0"
                    + "ip:198.51.100.7"
            )
        );

    private AuthenticationChallenge Challenge(AuthenticationSubject? subject)
    {
        DateTimeOffset now = F.Clock.GetUtcNow();
        return new(
            AuthenticationRules.Token(),
            "cloud",
            subject,
            "test-product",
            "binding",
            AuthenticationPurpose.Login,
            StrongAuthenticationMethods.Totp,
            AuthenticationAssurance.MultiFactor,
            null,
            "state",
            now,
            now.AddMinutes(5),
            0,
            0
        );
    }

    private static InteractiveSessionRecord Session(
        Guid id,
        string account,
        string? actor,
        long now,
        long later
    ) =>
        new()
        {
            Id = id,
            AccountKey = account,
            ApplicationId = "test-product",
            ClientId = "client",
            BindingHash = AuthenticationRules.Hash("binding"),
            CreatedUtcTicks = now,
            AbsoluteExpiresUtcTicks = later,
            RefreshExpiresUtcTicks = later,
            ProtectedAuthentication = "sealed",
            ActorAccountKey = actor,
        };

    private static InteractiveSessionTokenRecord Token(
        Guid session,
        string name,
        long later
    ) =>
        new()
        {
            Hash = AuthenticationRules.Hash(name),
            SessionId = session,
            Kind = 1,
            ExpiresUtcTicks = later,
        };

    private static ActionLimitRecord Limit(string digest, long later) =>
        new()
        {
            KeyHash = digest,
            Name = "test",
            WindowTicks = 1,
            Events = "1",
            ExpiresUtcTicks = later,
        };

    private static async Task<object> All<T>(
        ErasureContext context,
        System.Linq.Expressions.Expression<Func<T, object>> order
    )
        where T : class =>
        await context.Set<T>().AsNoTracking().OrderBy(order).ToListAsync();
}
