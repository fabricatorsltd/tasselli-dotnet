using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Prior-key erasure (lane U contract): rows a re-enrolled subject left
// under its pre-0.29 user id text. Every check refuses before any write;
// only rows proven to be the exact pair's go.
public sealed class LegacySubjectErasureTests
{
    private const string Legacy = "LEGACY-User-1";

    private const string LegacyLower = "legacy-user-1";

    private static readonly Guid Replacement = TestUserIds.Of("re-enrolled");

    // G-6: a re-enrolled subject keeps its login; the legacy erasure leaves
    // the limits of a login the resolver maps to the replacement account
    // and erases those of a login nobody uses any more.
    [Fact]
    public async Task TheReplacementSubjectsLoginsKeepTheirLimits()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        await SeedAsync(h, Legacy);
        await h.AddLoginLimitsAsync("ada@example.invalid");
        await h.AddLoginLimitsAsync("old-ada@example.invalid");
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton<IAuthenticationAccountResolver>(
                new ReplacementResolver()
            )
            .BuildServiceProvider();
        LegacySubjectErasureRequest request = Request() with
        {
            Logins = ["ada@example.invalid", "old-ada@example.invalid"],
        };

        SubjectErasureReport report = await Eraser(
                h,
                new Authorizer(request),
                services: services
            )
            .EraseLegacyAsync(request, default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Equal(1, report.LoginsSkipped);
        Assert.NotEqual(0, await h.LoginLimitRowsAsync("ada@example.invalid"));
        Assert.Equal(0, await h.LoginLimitRowsAsync("old-ada@example.invalid"));
    }

    // G-6: a re-enrolled subject often keeps its address. Mail keyed to the
    // replacement account at that spelling is not the legacy key's, so the
    // legacy erasure leaves it; unkeyed mail at the spelling still goes.
    [Fact]
    public async Task MailKeyedToTheReplacementSubjectIsProtected()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await SeedAsync(h, Legacy);
        await using var mail = new MailHarness(false);
        await mail.InitializeAsync();
        Guid current = await mail.EnqueueAsync(
            "ada@example.invalid",
            subject: new("cloud", Replacement)
        );
        await mail.EnqueueAsync("ada@example.invalid");
        LegacySubjectErasureRequest request = Request() with
        {
            MailAddresses = ["ada@example.invalid"],
        };

        SubjectErasureReport report = await Eraser(
                h,
                new Authorizer(request),
                stores: [mail.Store]
            )
            .EraseLegacyAsync(request, default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        SubjectErasureStoreReport outbox = report.Stores.Single(store =>
            store.Store == "mail_outbox"
        );
        Assert.Equal(1, outbox.Protected);
        Assert.Equal(1, outbox.MatchedByText);
        Assert.Equal(0, outbox.MatchedBySubjectKey);
        Assert.Equal(1, await mail.CountAsync("ada@example.invalid"));
        Assert.Equal(
            MailOutboxState.Pending,
            (await mail.RowAsync(current)).State
        );
    }

    [Fact]
    public Task OnlyTheExactLegacyPairsRowsAreErased() => Erases(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOnlyTheExactLegacyPairsRowsAreErased() => Erases(true);

    [Fact]
    public async Task InvalidAndCurrentSubjectsAreRefused()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await SeedAsync(h, Legacy);
        string before = await h.SnapshotAsync();
        (LegacySubjectErasureRequest Request, string Code)[] cases =
        [
            (
                Request() with
                {
                    Authority = "other",
                },
                SubjectErasureErrors.InvalidRequest
            ),
            (
                Request() with
                {
                    ReplacementUserId = Guid.Empty,
                },
                SubjectErasureErrors.InvalidRequest
            ),
            (
                Request() with
                {
                    ActorKey = "bad key",
                },
                SubjectErasureErrors.InvalidRequest
            ),
            (
                Request() with
                {
                    TenantPartition = "Bad Partition",
                },
                SubjectErasureErrors.InvalidRequest
            ),
            (
                Request() with
                {
                    LegacyUserId = h.A.UserId.ToString("D"),
                },
                SubjectErasureErrors.NotLegacy
            ),
        ];
        foreach ((LegacySubjectErasureRequest request, string code) in cases)
        {
            SubjectErasureReport report = await Eraser(
                    h,
                    new Authorizer(request)
                )
                .EraseLegacyAsync(request, default);
            Assert.Equal(SubjectErasureStatus.Refused, report.Status);
            Assert.Equal(code, report.ErrorCode);
        }
        Assert.Equal(before, await h.SnapshotAsync());
    }

    [Fact]
    public async Task AnythingButAnExactConfirmationRefuses()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await SeedAsync(h, Legacy);
        string before = await h.SnapshotAsync();
        LegacySubjectErasureRequest request = Request();
        ILegacySubjectErasureAuthorizer[] authorizers =
        [
            new Authorizer(null),
            new Authorizer(request with { ReplacementUserId = Guid.NewGuid() }),
            new Authorizer(request with { TenantPartition = "t2" }),
            new Authorizer(request with { ErasureId = Guid.NewGuid() }),
            new Authorizer(request) { Throw = true },
            new Authorizer(request) { Delay = TimeSpan.FromSeconds(30) },
        ];
        foreach (ILegacySubjectErasureAuthorizer authorizer in authorizers)
        {
            SubjectErasureReport report = await Eraser(
                    h,
                    authorizer,
                    new() { GateTimeout = TimeSpan.FromSeconds(1) }
                )
                .EraseLegacyAsync(request, default);
            Assert.Equal(SubjectErasureErrors.NotConfirmed, report.ErrorCode);
        }
        Assert.Equal(before, await h.SnapshotAsync());
    }

    // A tenant partition of 1 to 128 characters reaches the gate; a longer
    // one is refused before it.
    [Fact]
    public async Task ATenantPartitionAtTheLengthBoundsReachesTheGate()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await SeedAsync(h, Legacy);
        (string Partition, string Code)[] cases =
        [
            ("t", SubjectErasureErrors.NotConfirmed),
            (new string('t', 128), SubjectErasureErrors.NotConfirmed),
            (new string('t', 129), SubjectErasureErrors.InvalidRequest),
        ];
        foreach ((string partition, string code) in cases)
        {
            LegacySubjectErasureRequest request = Request() with
            {
                TenantPartition = partition,
            };
            SubjectErasureReport report = await Eraser(h, new Authorizer(null))
                .EraseLegacyAsync(request, default);
            Assert.Equal(SubjectErasureStatus.Refused, report.Status);
            Assert.Equal(code, report.ErrorCode);
        }
    }

    [Fact]
    public async Task AnAccountRowOfAnotherSubjectRefusesAndVariantsFindNothing()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await SeedAsync(h, Legacy);
        // A crafted row under the key of another text, naming the legacy id.
        string crafted = AuthenticationRules.LegacySubjectKey(
            "cloud",
            "crafted"
        );
        await AddLegacyAccountAsync(h, crafted, Legacy);
        string before = await h.SnapshotAsync();

        LegacySubjectErasureRequest wrong = Request() with
        {
            LegacyUserId = "crafted",
        };
        SubjectErasureReport refused = await Eraser(h, new Authorizer(wrong))
            .EraseLegacyAsync(wrong, default);
        Assert.Equal(SubjectErasureErrors.InvalidRequest, refused.ErrorCode);

        foreach (string variant in new[] { Legacy + " ", LegacyLower })
        {
            LegacySubjectErasureRequest request = Request() with
            {
                LegacyUserId = variant,
            };
            SubjectErasureReport report = await Eraser(
                    h,
                    new Authorizer(request)
                )
                .EraseLegacyAsync(request, default);
            Assert.Equal(SubjectErasureStatus.Completed, report.Status);
            Assert.Empty(report.Stores);
            Assert.False(report.EventWritten);
        }
        Assert.Equal(before, await h.SnapshotAsync());
    }

    [Fact]
    public async Task ATenantThatDoesNotMatchRefuses()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        string key = await SeedAsync(h, Legacy);
        await ChainAsync(h, key, "Access:t1");
        string before = await h.SnapshotAsync();

        LegacySubjectErasureRequest other = Request() with
        {
            TenantPartition = "t2",
        };
        SubjectErasureReport refused = await Eraser(h, new Authorizer(other))
            .EraseLegacyAsync(other, default);
        Assert.Equal(SubjectErasureErrors.InvalidRequest, refused.ErrorCode);
        Assert.Equal(before, await h.SnapshotAsync());

        LegacySubjectErasureRequest same = Request() with
        {
            TenantPartition = "t1",
        };
        SubjectErasureReport report = await Eraser(h, new Authorizer(same))
            .EraseLegacyAsync(same, default);
        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.True(report.TenantVerified);
    }

    [Fact]
    public async Task AResolverThatNamesAnotherTenantRefuses()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            false,
            new FixedResolver("t1")
        );
        await SeedAsync(h, Legacy);
        string before = await h.SnapshotAsync();

        LegacySubjectErasureRequest other = Request() with
        {
            TenantPartition = "t2",
        };
        SubjectErasureReport refused = await Eraser(h, new Authorizer(other))
            .EraseLegacyAsync(other, default);
        Assert.Equal(SubjectErasureErrors.InvalidRequest, refused.ErrorCode);
        Assert.Equal(before, await h.SnapshotAsync());

        LegacySubjectErasureRequest same = Request() with
        {
            TenantPartition = "t1",
        };
        SubjectErasureReport report = await Eraser(h, new Authorizer(same))
            .EraseLegacyAsync(same, default);
        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.True(report.TenantVerified);
    }

    [Fact]
    public async Task ARerunChangesNothingAndANormalErasureIdIsRefused()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await SeedAsync(h, Legacy);
        LegacySubjectErasureRequest request = Request();
        SubjectErasureReport first = await Eraser(h, new Authorizer(request))
            .EraseLegacyAsync(request, default);
        Assert.True(first.EventWritten);
        Assert.False(first.TenantVerified);
        string after = await h.SnapshotAsync();

        SubjectErasureReport again = await Eraser(h, new Authorizer(request))
            .EraseLegacyAsync(request, default);
        Assert.False(again.EventWritten);
        Assert.Equal(after, await h.SnapshotAsync());

        SubjectErasureReport normal = await h.Eraser()
            .EraseAsync(new(h.A, "staff-1"), default);
        LegacySubjectErasureRequest reused = Request() with
        {
            ErasureId = normal.ErasureId,
        };
        SubjectErasureReport refused = await Eraser(h, new Authorizer(reused))
            .EraseLegacyAsync(reused, default);
        Assert.Equal(SubjectErasureErrors.InvalidRequest, refused.ErrorCode);
    }

    [Fact]
    public async Task ACatalogThatCannotConfirmTouchesNothing()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await SeedAsync(h, Legacy);
        string before = await h.SnapshotAsync();
        LegacySubjectErasureRequest request = Request();

        SubjectErasureReport report = await Eraser(
                h,
                new Authorizer(request),
                catalog: new FakeDecoyCatalog { Unavailable = true }
            )
            .EraseLegacyAsync(request, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(
            "tasselli.decoys",
            Assert.Single(report.Stores).Participant
        );
        Assert.Equal(before, await h.SnapshotAsync());
    }

    [Fact]
    public void RegistrationNeedsAnAuthorizer()
    {
        var services = new ServiceCollection();
        services.AddTasselliLegacySubjectErasure<ErasureContext>();
        using ServiceProvider provider = services.BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<IOptions<SubjectErasureOptions>>()
                    .Value
            );
        Assert.Contains("ILegacySubjectErasureAuthorizer", error.Message);
    }

    private static async Task Erases(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        await h.SeedAsync();
        string key = await SeedAsync(h, Legacy);
        // The same id in another spelling is another subject: its rows stay.
        string lower = await SeedAsync(h, LegacyLower);
        string current = await h.SnapshotAsync();
        LegacySubjectErasureRequest request = Request() with
        {
            ActorKeys = ["staff-legacy"],
        };

        SubjectErasureReport report = await Eraser(h, new Authorizer(request))
            .EraseLegacyAsync(request, default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.True(report.EventWritten);
        int Deleted(string store) =>
            report.Stores.Single(item => item.Store == store).Deleted;
        Assert.Equal(1, Deleted("authentication_accounts"));
        Assert.Equal(1, Deleted("authentication_passwords"));
        Assert.Equal(1, Deleted("interactive_sessions"));
        Assert.Equal(1, Deleted("one_time_intents"));
        Assert.Equal(1, Deleted("authentication_action_confirmations"));
        Assert.Equal(1, Deleted("authentication_challenges"));
        Assert.Equal(1, Deleted("authentication_access_context"));
        await using ErasureContext context = h.F.CreateDbContext();
        Assert.False(
            await context
                .Set<AuthenticationAccountRecord>()
                .AnyAsync(row => row.Key == key)
        );
        Assert.True(
            await context
                .Set<AuthenticationAccountRecord>()
                .AnyAsync(row => row.Key == lower)
        );
        Assert.True(
            await context
                .Set<AuthenticationAccountRecord>()
                .AnyAsync(row => row.Key == h.KeyA)
        );
        Assert.Equal(
            1,
            await context
                .Set<OneTimeIntentRecord>()
                .CountAsync(row =>
                    row.Authority == "cloud" && row.UserId == LegacyLower
                )
        );
        AuthenticationAuditRecord erased = await h.EventAsync(report.ErasureId);
        Assert.Equal(key, erased.AccountKey);
        Assert.Equal("Authentication.SubjectErased", erased.EventCode);
        Assert.NotEqual(current, await h.SnapshotAsync());
        await h.F.SealAsync();
        Assert.True((await h.F.VerifyAsync()).IsValid);
    }

    private static LegacySubjectErasureRequest Request() =>
        new("cloud", Legacy, Replacement, null, "staff-1");

    private static LegacySubjectEraser Eraser(
        ErasureHarness h,
        ILegacySubjectErasureAuthorizer authorizer,
        SubjectErasureOptions? options = null,
        IDecoyCatalog? catalog = null,
        IServiceProvider? services = null,
        ISubjectErasureStore[]? stores = null
    ) =>
        new(
            new EfIdentityErasure<ErasureContext>(
                h.F.Store,
                Options.Create(h.Limits),
                Options.Create(new PasswordCredentialOptions()),
                Options.Create(new TasselliIdentityOptions()),
                services ?? new ServiceCollection().BuildServiceProvider()
            ),
            stores ?? [],
            authorizer,
            Options.Create(
                new StrongAuthenticationOptions { Authority = "cloud" }
            ),
            Options.Create(options ?? new SubjectErasureOptions()),
            h.F.Clock,
            catalog
        );

    // A 0.28 account under the legacy key with its rows; the payload names
    // the subject as text, as 0.28 wrote it.
    private static async Task<string> SeedAsync(ErasureHarness h, string legacy)
    {
        string key = AuthenticationRules.LegacySubjectKey("cloud", legacy);
        await AddLegacyAccountAsync(h, key, legacy);
        long now = h.F.Clock.GetUtcNow().UtcTicks;
        long later = h.F.Clock.GetUtcNow().AddMinutes(10).UtcTicks;
        await using ErasureContext context = h.F.CreateDbContext();
        context.Add(
            new AuthenticationPasswordRecord
            {
                AccountKey = key,
                ProtectedHash = "hash",
                UpdatedUtcTicks = now,
            }
        );
        context.Add(
            new InteractiveSessionRecord
            {
                Id = Guid.NewGuid(),
                AccountKey = key,
                ApplicationId = "test-product",
                ClientId = "client",
                BindingHash = AuthenticationRules.Hash("binding"),
                CreatedUtcTicks = now,
                AbsoluteExpiresUtcTicks = later,
                RefreshExpiresUtcTicks = later,
                ProtectedAuthentication = "sealed",
            }
        );
        context.Add(
            new OneTimeIntentRecord
            {
                Id = Guid.NewGuid(),
                Purpose = "password-reset",
                Authority = "cloud",
                UserId = legacy,
                TokenHash = AuthenticationRules.Hash(Guid.NewGuid().ToString()),
                CreatedUtcTicks = now,
                ExpiresUtcTicks = later,
            }
        );
        context.Add(ErasureHarness.Confirmation(key, now, later));
        context.Add(
            new AuthenticationAuditRecord
            {
                Id = Guid.NewGuid(),
                AuthorityHash = AuthenticationRules.Hash("cloud"),
                AccountKey = key,
                EventCode = "Authentication.SessionCreated",
                OccurredUtcTicks = now,
            }
        );
        if (legacy == Legacy)
        {
            context.Add(
                new AuthenticationAccessContextRecord
                {
                    AuditId = Guid.NewGuid(),
                    AccountKey = "staff-legacy",
                    OccurredUtcTicks = now,
                    ProtectedContext = "context",
                    Commitment = new string('0', 64),
                    ExpiresUtcTicks = later,
                }
            );
        }
        // A 0.28 challenge payload: the subject's user id is text.
        string challengeKey = AuthenticationRules.Hash("challenge-" + legacy);
        context.Add(
            new AuthenticationChallengeRecord
            {
                Key = challengeKey,
                CreatedUtcTicks = now,
                ExpiresUtcTicks = later,
                ProtectedPayload = h.F.StateProtector.Protect(
                    "challenge:" + challengeKey,
                    JsonSerializer.Serialize(
                        new
                        {
                            Id = "challenge-" + legacy,
                            Subject = new
                            {
                                Authority = "cloud",
                                UserId = legacy,
                            },
                        }
                    )
                ),
            }
        );
        await context.SaveChangesAsync();
        return key;
    }

    private static async Task AddLegacyAccountAsync(
        ErasureHarness h,
        string key,
        string legacy
    )
    {
        await using ErasureContext context = h.F.CreateDbContext();
        context.Add(
            new AuthenticationAccountRecord
            {
                Key = key,
                ProtectedPayload = h.F.StateProtector.Protect(
                    "account:" + key,
                    JsonSerializer.Serialize(
                        new
                        {
                            Subject = new
                            {
                                Authority = "cloud",
                                UserId = legacy,
                            },
                            Version = 0,
                        }
                    )
                ),
            }
        );
        await context.SaveChangesAsync();
    }

    private static async Task ChainAsync(
        ErasureHarness h,
        string key,
        string chain
    )
    {
        await using ErasureContext context = h.F.CreateDbContext();
        Guid[] ids = await context
            .Set<AuthenticationAuditRecord>()
            .Where(row => row.AccountKey == key)
            .Select(row => row.Id)
            .ToArrayAsync();
        foreach (Guid id in ids)
        {
            context.Add(
                new AuthenticationAuditChainRecord
                {
                    AuditId = id,
                    ChainId = chain,
                    OccurredUtcTicks = 1,
                    ContentHash = new string('0', 64),
                }
            );
        }
        await context.SaveChangesAsync();
    }

    // The product resolves the subject's current login to its re-enrolled
    // account.
    private sealed class ReplacementResolver : IAuthenticationAccountResolver
    {
        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AuthenticationSubject?>(
                login == "ada@example.invalid"
                    ? new AuthenticationSubject("cloud", Replacement)
                    : null
            );
    }

    private sealed class Authorizer(LegacySubjectErasureRequest? expected)
        : ILegacySubjectErasureAuthorizer
    {
        public bool Throw { get; init; }

        public TimeSpan? Delay { get; init; }

        public async Task<bool> ConfirmAsync(
            LegacySubjectErasureRequest request,
            CancellationToken cancellationToken
        )
        {
            if (Delay is { } delay)
            {
                await Task.Delay(delay, CancellationToken.None);
            }
            return Throw
                ? throw new InvalidOperationException("secret")
                : expected is not null
                    && request.Authority == expected.Authority
                    && request.LegacyUserId == expected.LegacyUserId
                    && request.ReplacementUserId == expected.ReplacementUserId
                    && request.TenantPartition == expected.TenantPartition
                    && request.ErasureId == expected.ErasureId;
        }
    }

    private sealed class FixedResolver(string partition)
        : IAuditPartitionResolver
    {
        public ValueTask<string> ResolveAsync(
            AuditPartitionRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(partition);
    }
}
