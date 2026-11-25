using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class StaffPasswordResetTests
{
    private const string NewPassword = "a brand new passphrase";
    private const string Issued = "Authentication.PasswordResetIssued";
    private const string Completed = "Authentication.PasswordReset";

    [Fact]
    public async Task TheLinkIsAuditedBeforeItIsMailedAndNeverReturned()
    {
        Assert.All(
            typeof(PasswordResetService)
                .GetMethods()
                .Where(method =>
                    method.Name
                    == nameof(PasswordResetService.IssueForSubjectAsync)
                ),
            method => Assert.Equal(typeof(Task), method.ReturnType)
        );
        var mailer = new AuditingMailer();
        await using var r = new ResetFixture(more: services =>
            services.AddSingleton<IPasswordResetMailer>(mailer)
        );
        mailer.Fixture = r.F;
        await r.InitializeAsync();
        await r.F.SeedAsync();
        AuthenticationAccount before = await r.F.AccountAsync();

        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");

        PasswordResetLink link = Assert.Single(mailer.Links);
        Assert.Equal(r.F.Subject, link.Subject);
        Assert.Equal(PasswordResetIssuerKind.Staff, link.Issuer.Kind);
        Assert.Equal("staff:42", link.Issuer.ActorKey);
        Assert.Null(link.Context);
        Assert.Equal(["staff:42"], Assert.Single(mailer.IssuedAtSend));
        await using (PrimitivesContext context = r.Intents.CreateDbContext())
        {
            OneTimeIntentRecord row = await context
                .Set<OneTimeIntentRecord>()
                .SingleAsync();
            Assert.Equal(64, row.Purpose.Length);
            Assert.Equal(
                PasswordResetService.StaffPurposePrefix
                    + AuthenticationRules.Hash("staff:42")[..32],
                row.Purpose
            );
            Assert.Equal(before.CredentialVersion, row.CredentialVersion);
        }

        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(link.Token, NewPassword)
        );
        Assert.Equal(["staff:42"], await ActorsAsync(r.F, Completed));
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await r.F.LoginAsync(password: NewPassword)).Status
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SessionsEndByDefaultAndSurviveOnRequest(bool revoke)
    {
        await using var r = new ResetFixture(options =>
            options.ResetSessionEffect = FactorChangeSessionEffect.Preserve
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        (SessionGrant grant, SessionClient session) = await SignInAsync(r.F);

        if (revoke)
        {
            await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");
        }
        else
        {
            await r.Reset.IssueForSubjectAsync(
                r.F.Subject,
                "staff:42",
                revokeSessions: false
            );
        }

        Task<SessionIdentity> authenticate = r.F.Sessions.AuthenticateAsync(
            grant.AccessToken,
            session
        );
        if (revoke)
        {
            await Assert.ThrowsAnyAsync<StrongAuthenticationException>(() =>
                authenticate
            );
            Assert.Equal(
                ["staff:42"],
                await ActorsAsync(
                    r.F,
                    "Authentication.IdentitySessionsInvalidated"
                )
            );
        }
        else
        {
            await authenticate;
            Assert.Empty(
                await ActorsAsync(
                    r.F,
                    "Authentication.IdentitySessionsInvalidated"
                )
            );
        }
        // Revoking sessions leaves the credential version, so the link works.
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(
                Assert.Single(r.Mailer.Links).Token,
                NewPassword
            )
        );
    }

    [Fact]
    public async Task EachCompletionIsAttributedToTheStaffMemberWhoIssuedTheLink()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();

        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:a");
        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:b");
        PasswordResetLink[] links = [.. r.Mailer.Links];
        Assert.Equal(2, links.Length);

        // The earlier link, so the match is by digest and not the latest row.
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(links[0].Token, NewPassword)
        );
        Assert.Equal(["staff:a"], await ActorsAsync(r.F, Completed));
        Assert.Equal(
            PasswordResetStatus.CredentialChanged,
            await r.Reset.CompleteAsync(links[1].Token, NewPassword)
        );
        Assert.Equal(
            ["staff:a", "staff:b"],
            (await ActorsAsync(r.F, Issued)).Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task TheContextReachesOnlyTheMailerBesideTheStaffIssuer()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        var context = new Dictionary<string, string>
        {
            ["ticket"] = "context-marker-91c2",
        };

        await r.Reset.IssueForSubjectAsync(
            r.F.Subject,
            "staff:42",
            context: context
        );
        context["ticket"] = "changed after the call";
        // The 0.26 call shape with a token still binds.
        await r.Reset.IssueForSubjectAsync(
            r.F.Subject,
            "staff:7",
            false,
            CancellationToken.None
        );

        PasswordResetLink[] links = [.. r.Mailer.Links];
        Assert.Equal(2, links.Length);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["ticket"] = "context-marker-91c2",
            },
            links[0].Context
        );
        Assert.Equal("staff:42", links[0].Issuer.ActorKey);
        Assert.Null(links[1].Context);
        Assert.Equal("staff:7", links[1].Issuer.ActorKey);
        Assert.Equal("[password reset issuer]", links[0].Issuer.ToString());
        string stored = await r.StoredTextAsync();
        Assert.Contains("staff:42", stored, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "context-marker-91c2",
            stored,
            StringComparison.Ordinal
        );
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(links[0].Token, NewPassword)
        );
        Assert.Equal(["staff:42"], await ActorsAsync(r.F, Completed));
    }

    [Fact]
    public async Task AContextBeyondTheLimitsThrowsBeforeAnySessionEnds()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        (SessionGrant grant, SessionClient session) = await SignInAsync(r.F);

        foreach (
            Dictionary<string, string> context in PasswordResetTests
                .InvalidContexts()
                .Cast<object[]>()
                .Select(row => (Dictionary<string, string>)row[0])
        )
        {
            await Assert.ThrowsAsync<ArgumentException>("context", () =>
                r.Reset.IssueForSubjectAsync(
                    r.F.Subject,
                    "staff:42",
                    context: context
                )
            );
        }

        Assert.Equal(0, r.Mailer.Attempts);
        Assert.Empty(await ActorsAsync(r.F, Issued));
        await r.F.Sessions.AuthenticateAsync(grant.AccessToken, session);
        await using PrimitivesContext stored = r.Intents.CreateDbContext();
        Assert.Equal(0, await stored.Set<OneTimeIntentRecord>().CountAsync());
    }

    [Fact]
    public void TheStaffIssuerNeedsAnActorKey()
    {
        Assert.ThrowsAny<ArgumentException>(() =>
            PasswordResetIssuer.Staff("")
        );
        Assert.ThrowsAny<ArgumentException>(() =>
            PasswordResetIssuer.Staff(null!)
        );
        Assert.Throws<ArgumentNullException>(() =>
            new PasswordResetLink(
                new("cloud", TestUserIds.Of("user-1")),
                "token",
                DateTimeOffset.UnixEpoch
            )
            {
                Issuer = null!,
            }
        );
    }

    [Fact]
    public void The026SignaturesStayForCompiledCallers()
    {
        Assert.NotNull(
            typeof(PasswordResetService).GetMethod(
                nameof(PasswordResetService.RequestAsync),
                [typeof(string), typeof(string), typeof(CancellationToken)]
            )
        );
        Assert.NotNull(
            typeof(PasswordResetService).GetMethod(
                nameof(PasswordResetService.IssueForSubjectAsync),
                [
                    typeof(AuthenticationSubject),
                    typeof(string),
                    typeof(bool),
                    typeof(CancellationToken),
                ]
            )
        );
        Assert.NotNull(
            typeof(PasswordResetLink).GetConstructor([
                typeof(AuthenticationSubject),
                typeof(string),
                typeof(DateTimeOffset),
            ])
        );
    }

    [Fact]
    public async Task ALinkWhoseIssueRowIsGoneIsAttributedToTheStaffPath()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");
        await using (PasswordContext context = r.F.Factory.CreateDbContext())
        {
            await context
                .Set<AuthenticationAuditRecord>()
                .Where(row => row.EventCode == Issued)
                .ExecuteDeleteAsync();
        }

        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(
                Assert.Single(r.Mailer.Links).Token,
                NewPassword
            )
        );
        Assert.Equal(
            ["foundation.password-reset.staff"],
            await ActorsAsync(r.F, Completed)
        );
    }

    [Fact]
    public async Task AStoreWithoutTheIssuerLookupCompletesUnderTheStaffPath()
    {
        await using var r = new ResetFixture(more: services =>
            services.AddScoped<IPasswordCredentialStore>(
                provider => new NoLookupStore(
                    new EfStrongAuthenticationStore<PasswordContext>(
                        provider.GetRequiredService<
                            IDbContextFactory<PasswordContext>
                        >(),
                        provider.GetRequiredService<IAuthenticationStateProtector>()
                    )
                )
            )
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");

        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(
                Assert.Single(r.Mailer.Links).Token,
                NewPassword
            )
        );
        Assert.Equal(
            ["foundation.password-reset.staff"],
            await ActorsAsync(r.F, Completed)
        );
    }

    [Fact]
    public async Task AMailerFailureReachesTheCallerAndKeepsTheRecord()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        r.Mailer.Failure = new InvalidOperationException("smtp down");

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42")
        );

        Assert.Equal(1, r.Mailer.Attempts);
        Assert.Empty(r.Mailer.Links);
        Assert.Equal(["staff:42"], await ActorsAsync(r.F, Issued));
        await using PrimitivesContext context = r.Intents.CreateDbContext();
        Assert.Equal(1, await context.Set<OneTimeIntentRecord>().CountAsync());
    }

    [Fact]
    public async Task AnInvalidActorOrAForeignSubjectChangesNothing()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        (SessionGrant grant, SessionClient session) = await SignInAsync(r.F);

        foreach (
            string actor in new[]
            {
                "",
                "staff 42",
                "staff@example.com",
                "foundation.password-reset",
                "foundation.password-reset.staff",
            }
        )
        {
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                r.Reset.IssueForSubjectAsync(r.F.Subject, actor)
            );
        }
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            r.Reset.IssueForSubjectAsync(r.F.Subject, null!)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            r.Reset.IssueForSubjectAsync(r.F.Subject, new string('a', 129))
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            r.Reset.IssueForSubjectAsync(
                new("elsewhere", TestUserIds.Of("user-1")),
                "staff:42"
            )
        );

        Assert.Equal(0, r.Mailer.Attempts);
        Assert.Empty(await ActorsAsync(r.F, Issued));
        await r.F.Sessions.AuthenticateAsync(grant.AccessToken, session);
        await using PrimitivesContext context = r.Intents.CreateDbContext();
        Assert.Equal(0, await context.Set<OneTimeIntentRecord>().CountAsync());
    }

    [Fact]
    public async Task SelfServiceLinksKeepTheirPurposeAndActor()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.IssueForSubjectAsync(
            r.F.Subject,
            "staff:42",
            revokeSessions: false
        );
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        PasswordResetLink[] links = [.. r.Mailer.Links];
        Assert.Equal(2, links.Length);
        await using (PrimitivesContext context = r.Intents.CreateDbContext())
        {
            Assert.Equal(
                1,
                await context
                    .Set<OneTimeIntentRecord>()
                    .CountAsync(row =>
                        row.Purpose == PasswordResetService.Purpose
                    )
            );
        }

        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(links[1].Token, NewPassword)
        );
        Assert.Equal(
            ["foundation.password-reset"],
            await ActorsAsync(r.F, Completed)
        );
        // Both links shared the credential version.
        Assert.Equal(
            PasswordResetStatus.CredentialChanged,
            await r.Reset.CompleteAsync(links[0].Token, NewPassword)
        );
    }

    [Theory]
    [InlineData("foundation.password-reset.other")]
    [InlineData("foundation.password-reset.staff.0123456789abcdef")]
    [InlineData(
        "foundation.password-reset.staff.0123456789abcdef0123456789abcdeg"
    )]
    [InlineData(
        "foundation.password-reset.staffx0123456789abcdef0123456789abcdef"
    )]
    public async Task OtherPurposesAreNotResetLinks(string purpose)
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        OneTimeIntentService intents =
            r.F.Services.GetRequiredService<OneTimeIntentService>();
        IssuedOneTimeIntent issued = await intents.IssueAsync(
            purpose,
            r.F.Subject,
            (await r.F.AccountAsync()).CredentialVersion,
            TimeSpan.FromMinutes(30)
        );

        Assert.Equal(
            PasswordResetStatus.Invalid,
            await r.Reset.CompleteAsync(issued.Token, NewPassword)
        );
        Assert.Empty(await ActorsAsync(r.F, Completed));
    }

    [Fact]
    public async Task StoresWithoutAuditEventsRefuseByDefault()
    {
        IPasswordCredentialStore store = new MinimalStore();
        AuthenticationSubject subject = new("cloud", TestUserIds.Of("user-1"));

        await Assert.ThrowsAsync<NotSupportedException>(() =>
            store.RecordEventAsync(
                subject,
                Issued,
                "staff:42",
                DateTimeOffset.UnixEpoch,
                default
            )
        );
        await Assert.ThrowsAsync<NotSupportedException>(() =>
            store.FindResetIssuerAsync(subject, new string('0', 32), default)
        );
    }

    [Fact]
    public Task TheStoreRecordsAndFindsTheIssuer() =>
        StoreRecordsAndFindsTheIssuerAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheStoreRecordsAndFindsTheIssuerOnPostgres() =>
        StoreRecordsAndFindsTheIssuerAsync(postgres: true);

    private static async Task StoreRecordsAndFindsTheIssuerAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        await f.SeedAsync();
        AuthenticationSubject other = new("cloud", TestUserIds.Of("user-2"));
        IPasswordCredentialStore store = f.PasswordStore;
        DateTimeOffset now = f.Clock.GetUtcNow();
        AuthenticationAccount before = await f.AccountAsync();

        await store.RecordEventAsync(
            f.Subject,
            Issued,
            "staff:a",
            now,
            default
        );
        await store.RecordEventAsync(
            f.Subject,
            Issued,
            "staff:b",
            now,
            default
        );
        await store.RecordEventAsync(
            f.Subject,
            Issued,
            "staff:b",
            now,
            default
        );
        await store.RecordEventAsync(other, Issued, "staff:c", now, default);
        await store.RecordEventAsync(
            f.Subject,
            "Authentication.Other",
            "staff:d",
            now,
            default
        );

        Assert.Equal(
            "staff:a",
            await store.FindResetIssuerAsync(
                f.Subject,
                Digest("staff:a"),
                default
            )
        );
        Assert.Equal(
            "staff:b",
            await store.FindResetIssuerAsync(
                f.Subject,
                Digest("staff:b"),
                default
            )
        );
        // Another subject's row and another event code do not count.
        Assert.Null(
            await store.FindResetIssuerAsync(
                f.Subject,
                Digest("staff:c"),
                default
            )
        );
        Assert.Null(
            await store.FindResetIssuerAsync(
                f.Subject,
                Digest("staff:d"),
                default
            )
        );
        Assert.Null(
            await store.FindResetIssuerAsync(
                f.Subject,
                AuthenticationRules.Hash("staff:a"),
                default
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            store.RecordEventAsync(f.Subject, Issued, "staff a", now, default)
        );
        // An audit event changes no account version.
        AuthenticationAccount after = await f.AccountAsync();
        Assert.Equal(before.CredentialVersion, after.CredentialVersion);
        Assert.Equal(before.SecurityVersion, after.SecurityVersion);
        Assert.Equal(before.SessionVersion, after.SessionVersion);
    }

    private static string Digest(string actor) =>
        AuthenticationRules.Hash(actor)[..32];

    private static async Task<List<string?>> ActorsAsync(
        PasswordFixture f,
        string code
    )
    {
        await using PasswordContext context = f.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .Where(row => row.EventCode == code)
            .Select(row => row.ActorKey)
            .ToListAsync();
    }

    private static async Task<(SessionGrant, SessionClient)> SignInAsync(
        PasswordFixture f
    )
    {
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult login = await f.LoginAsync(client: client);
        SessionGrant grant = await f.Sessions.LoginWithInformationAsync(
            f.Subject,
            login.Proof!.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null
        );
        SessionClient session = new(
            grant.Session.Profile,
            grant.Session.ClientId,
            grant.Binding
        );
        await f.Sessions.AuthenticateAsync(grant.AccessToken, session);
        return (grant, session);
    }

    // Reads the issue audit rows at the moment the link is handed over.
    private sealed class AuditingMailer : IPasswordResetMailer
    {
        public PasswordFixture? Fixture { get; set; }
        public List<PasswordResetLink> Links { get; } = [];
        public List<List<string?>> IssuedAtSend { get; } = [];

        public async Task SendAsync(
            PasswordResetLink link,
            CancellationToken cancellationToken
        )
        {
            IssuedAtSend.Add(await ActorsAsync(Fixture!, Issued));
            Links.Add(link);
        }
    }

    // Records audit events but has no issuer lookup.
    private sealed class NoLookupStore(IPasswordCredentialStore inner)
        : IPasswordCredentialStore
    {
        public Task<PasswordCredential?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => inner.ReadAsync(subject, cancellationToken);

        public Task<PasswordWriteStatus> WriteAsync(
            PasswordWrite write,
            CancellationToken cancellationToken
        ) => inner.WriteAsync(write, cancellationToken);

        public Task RecordRejectionAsync(
            string authority,
            AuthenticationSubject? subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.RecordRejectionAsync(
                authority,
                subject,
                now,
                cancellationToken
            );

        public Task RecordEventAsync(
            AuthenticationSubject subject,
            string eventCode,
            string? actorKey,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.RecordEventAsync(
                subject,
                eventCode,
                actorKey,
                now,
                cancellationToken
            );
    }

    private sealed class MinimalStore : IPasswordCredentialStore
    {
        public Task<PasswordCredential?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult<PasswordCredential?>(null);

        public Task<PasswordWriteStatus> WriteAsync(
            PasswordWrite write,
            CancellationToken cancellationToken
        ) => Task.FromResult(PasswordWriteStatus.Conflict);

        public Task RecordRejectionAsync(
            string authority,
            AuthenticationSubject? subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }
}
