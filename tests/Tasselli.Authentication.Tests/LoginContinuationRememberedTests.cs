using System.Collections.Immutable;
using System.Net;
using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, The remembered factor inside a zone, at the login flow: the offer,
// the issue after a TOTP or passkey, and the use of a presented grant at the
// primary step, each condition on its own.
public sealed partial class LoginContinuationTests
{
    private const string ReAuthenticated = "another correct passphrase";
    private const string IssuedCode = "Authentication.RememberedFactorIssued";
    private const string UsedCode = "Authentication.RememberedFactorUsed";
    private const string RejectedCode =
        "Authentication.RememberedFactorRejected";

    [Fact]
    public async Task ATotpLoginInsideAListedZoneOffersAndIssuesAGrant()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);

        (LoginStep prompt, string secret) = await rig.IssueAsync(totp);

        Assert.True(prompt.RememberFactorOffered);
        RememberedFactorGrant grant = (
            await rig.Store.FindAsync(
                RememberedFactorAccess.Hash(secret),
                default
            )
        )!;
        Assert.Equal(f.Subject, grant.Subject);
        Assert.Equal("office", grant.ZoneId);
        Assert.Equal(StrongAuthenticationMethods.Totp, grant.Method);
        Assert.Equal(
            rig.Snapshot.RelaxationZoneFingerprint("office"),
            grant.ZoneFingerprint
        );
        // Not sliding: factor verification plus the lifetime.
        Assert.Equal(
            grant.FactorVerifiedAt + TimeSpan.FromDays(7),
            grant.ExpiresAt
        );
        Assert.Equal(1, await f.AuditCountAsync(IssuedCode));
    }

    [Fact]
    public async Task AGrantLetsTheNextLoginInTheZoneSkipTheSecondFactorAsAMultiFactorSession()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        DateTimeOffset verified = (
            await rig.GrantAsync(secret)
        ).FactorVerifiedAt;
        f.Clock.Advance(TimeSpan.FromDays(2));
        DateTimeOffset usedTotpAt = (await f.AccountAsync())
            .Totp!
            .LastUsedAt!
            .Value;

        LoginStep step = await rig.StartAsync(secret);

        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        SessionAuthentication session = step.Grant!.Session.Authentication;
        Assert.Equal(AuthenticationAssurance.MultiFactor, session.Assurance);
        Assert.Equal(StrongAuthenticationMethods.Totp, session.Method);
        // The older instant: the factor, two days ago, not this primary.
        Assert.Equal(verified, session.AuthenticatedAt);
        Assert.NotNull(session.RememberedFactorId);
        Assert.Equal("office", session.RememberedFactorZoneId);
        Assert.Equal(
            rig.Snapshot.RelaxationZoneFingerprint("office"),
            session.RememberedFactorZoneFingerprint
        );
        // A remembered login verifies no factor: its last use is unchanged.
        Assert.Equal(usedTotpAt, (await f.AccountAsync()).Totp!.LastUsedAt);
        Assert.Equal(1, await f.AuditCountAsync(UsedCode));
        Assert.Null(step.RememberedFactor);
    }

    [Fact]
    public async Task AGrantIsNotSlidingByUse()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        RememberedFactorGrant before = await rig.GrantAsync(secret);

        f.Clock.Advance(TimeSpan.FromDays(1));
        await rig.StartAsync(secret);

        Assert.Equal(
            before.ExpiresAt,
            (await rig.GrantAsync(secret)).ExpiresAt
        );
    }

    [Fact]
    public async Task APresentedGrantInAHostZoneThatOverlapsAnotherStillWorks()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        // The first host zone that holds the address is not the listed one.
        Rig rig = new(f, wide: true);

        (_, string secret) = await rig.IssueAsync(totp);
        LoginStep step = await rig.StartAsync(secret);

        Assert.Equal("office", (await rig.GrantAsync(secret)).ZoneId);
        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
    }

    [Theory]
    [InlineData("asked-not")]
    [InlineData("outside-listed")]
    [InlineData("zone-changes-between-steps")]
    [InlineData("not-allow")]
    [InlineData("excluded-role")]
    [InlineData("option-off")]
    [InlineData("pre-upgrade")]
    public async Task NoGrantIsIssuedWhenAConditionOfTheIssueFails(
        string condition
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        AccessRule rule = AccessPolicyTestSupport.Rule(
            "mfa-everywhere",
            AccessOutcome.RequireMultiFactor
        );
        Rig rig = condition switch
        {
            "not-allow" => new(f, rules: [rule]),
            "excluded-role" => new(f, excluded: ["admin"], roles: ["admin"]),
            "option-off" => new(f, enabled: false),
            _ => new(f),
        };
        string address = condition == "outside-listed" ? Branch : Office;
        SessionClient client = PasswordFixture.NewClient();
        LoginStep prompt = await rig.Flow(
                condition == "pre-upgrade" ? null : address
            )
            .StartAsync(await VerifyAsync(f, client), Start(client));
        Assert.Equal(LoginStepStatus.SecondFactorRequired, prompt.Status);
        // Offered whatever the outcome and the roles, which the offer must
        // not tell before a session exists; not offered outside every listed
        // zone or without the option.
        Assert.Equal(
            condition
                is "asked-not"
                    or "zone-changes-between-steps"
                    or "not-allow"
                    or "excluded-role",
            prompt.RememberFactorOffered
        );

        LoginStep step = await rig.Flow(
                condition == "zone-changes-between-steps" ? Branch : address
            )
            .CompleteSecondFactorAsync(
                prompt.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, totp),
                Start(client) with
                {
                    RememberFactor = condition != "asked-not",
                }
            );

        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        Assert.Null(step.RememberedFactor);
        Assert.Equal(0, await f.AuditCountAsync(IssuedCode));
    }

    [Fact]
    public async Task ThePromptOffersTheChoiceWhenARealFactorIsAmongTheMethods()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        Rig rig = new(f);
        SessionClient client = PasswordFixture.NewClient();

        LoginStep prompt = await rig.Flow(Office)
            .StartAsync(await VerifyAsync(f, client), Start(client));

        Assert.True(prompt.RememberFactorOffered);
        Assert.True(
            prompt.Methods.HasFlag(StrongAuthenticationMethods.Recovery)
        );
    }

    [Fact]
    public async Task AReplayedResponseNeverCarriesTheSecret()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep prompt = await rig.Flow(Office)
            .StartAsync(await VerifyAsync(f, client), Start(client));
        LoginStart ask = Start(client) with { RememberFactor = true };

        LoginStep first = await rig.Flow(Office)
            .CompleteSecondFactorAsync(
                prompt.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, totp),
                ask
            );
        LoginStep again = await rig.Flow(Office)
            .CompleteSecondFactorAsync(
                prompt.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, totp),
                ask
            );

        Assert.NotNull(first.RememberedFactor);
        Assert.Equal(LoginStepStatus.SignedIn, again.Status);
        Assert.Null(again.RememberedFactor);
        Assert.Equal(1, await f.AuditCountAsync(IssuedCode));
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("malformed")]
    [InlineData("revoked")]
    [InlineData("expired")]
    [InlineData("password-set")]
    [InlineData("credentials-changed")]
    [InlineData("outside-zone")]
    [InlineData("other-listed-zone")]
    [InlineData("zone-edited")]
    [InlineData("zone-unlisted")]
    [InlineData("not-allow")]
    [InlineData("excluded-now")]
    [InlineData("option-off")]
    [InlineData("use-declined")]
    public async Task AGrantThatFailsAnyUseConditionAsksForTheSecondFactorAsIfNoneWasPresented(
        string failure
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        string password = PasswordFixture.Password;
        Rig issued = new(f);
        (_, string secret) = await issued.IssueAsync(totp);
        RememberedFactorGrant grant = await issued.GrantAsync(secret);
        var signals = new RecordingSignalWriter();
        string address = Office;
        Rig rig = new(f, signals: signals);
        switch (failure)
        {
            case "unknown":
                secret = AuthenticationRules.Token();
                break;
            case "malformed":
                secret = "short";
                break;
            case "revoked":
                Assert.True(
                    await issued.Store.RevokeAsync(grant, f.Clock.GetUtcNow())
                );
                break;
            case "expired":
                f.Clock.Advance(TimeSpan.FromDays(8));
                break;
            case "password-set":
                await WriteAsync(f, "set");
                password = ReAuthenticated;
                break;
            case "credentials-changed":
                await WriteAsync(f, "factor");
                break;
            case "outside-zone":
                address = Branch;
                break;
            case "other-listed-zone":
                // Branch is listed too: inside some listed zone is not
                // inside the zone of this grant.
                rig = new(f, listed: ["office", "branch"], signals: signals);
                address = Branch;
                break;
            case "zone-edited":
                rig = new(
                    f,
                    officeNetwork: "198.51.100.0/25",
                    signals: signals
                );
                break;
            case "zone-unlisted":
                rig = new(f, listed: ["branch"], signals: signals);
                break;
            case "not-allow":
                rig = new(
                    f,
                    signals: signals,
                    rules:
                    [
                        AccessPolicyTestSupport.Rule(
                            "mfa-everywhere",
                            AccessOutcome.RequireMultiFactor
                        ),
                    ]
                );
                break;
            case "excluded-now":
                rig = new(
                    f,
                    signals: signals,
                    excluded: ["admin"],
                    roles: ["admin"]
                );
                break;
            case "option-off":
                rig = new(f, enabled: false, signals: signals);
                break;
        }
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult primary = await f.Passwords.VerifyLoginAsync(
            new("alice@example.com", password, client)
            {
                NetworkPartition = PasswordFixture.Network,
            },
            false,
            default
        );
        LoginStart start = Start(client) with
        {
            RememberedFactor = secret,
            UseRememberedFactor = failure != "use-declined",
        };

        LoginStep step = await rig.Flow(address).StartAsync(primary, start);

        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);
        Assert.NotNull(step.Continuation);
        Assert.Equal(0, await f.AuditCountAsync(UsedCode));
        Assert.Equal(
            failure == "outside-zone" || failure == "other-listed-zone",
            signals.Signals.Any(signal =>
                signal.Rule == SecurityRules.AccessRememberedOutside
            )
        );
        // A secret that names no grant leaves no row; a refused grant leaves
        // one reason on its owner.
        Assert.Equal(
            failure
                is "unknown"
                    or "malformed"
                    or "use-declined"
                    or "option-off"
                ? 0
                : 1,
            await f.AuditCountAsync(RejectedCode)
        );
    }

    [Theory]
    [InlineData("expired", RememberedFactorRejection.Expired)]
    [InlineData("old-factor", RememberedFactorRejection.Expired)]
    [InlineData("security-version", RememberedFactorRejection.Version)]
    [InlineData("credential-version", RememberedFactorRejection.Version)]
    [InlineData("outside-zone", RememberedFactorRejection.OutsideZone)]
    [InlineData("revoked", RememberedFactorRejection.Policy)]
    [InlineData("other-account", RememberedFactorRejection.Policy)]
    [InlineData("method-gone", RememberedFactorRejection.Policy)]
    [InlineData("not-allow", RememberedFactorRejection.Policy)]
    [InlineData("no-state", RememberedFactorRejection.Policy)]
    public async Task EachUseConditionRefusesWithItsOwnReason(
        string failure,
        RememberedFactorRejection reason
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        RememberedFactorGrant grant = await rig.GrantAsync(secret);
        AuthenticationAccount account = await f.AccountAsync();
        LoginEpoch epoch = Epoch(account);
        LoginAccessState? state = Allowed();
        AuthenticationSubject subject = f.Subject;
        StrongAuthenticationMethods offered = StrongAuthenticationMethods.Totp;
        var maximumAge = TimeSpan.FromDays(30);
        string address = Office;
        switch (failure)
        {
            case "expired":
                f.Clock.Advance(TimeSpan.FromDays(8));
                break;
            case "old-factor":
                f.Clock.Advance(TimeSpan.FromDays(2));
                maximumAge = TimeSpan.FromDays(1);
                break;
            case "security-version":
                epoch = epoch with
                {
                    SecurityVersion = epoch.SecurityVersion + 1,
                };
                break;
            case "credential-version":
                epoch = epoch with
                {
                    CredentialVersion = epoch.CredentialVersion + 1,
                };
                break;
            case "outside-zone":
                address = Branch;
                break;
            case "revoked":
                Assert.True(
                    await rig.Store.RevokeAsync(grant, f.Clock.GetUtcNow())
                );
                break;
            case "other-account":
                subject = new("cloud", TestUserIds.Of("user-2"));
                break;
            case "method-gone":
                offered = StrongAuthenticationMethods.Passkey;
                break;
            case "not-allow":
                state = state with
                {
                    Outcome = (int)AccessOutcome.RequireMultiFactor,
                };
                break;
            case "no-state":
                state = null;
                break;
        }
        RememberedFactorAccess remembered = rig.Remembered(address);

        RememberedFactorGrant? used = await remembered.TryUseAsync(
            subject,
            secret,
            state,
            offered,
            epoch,
            false,
            maximumAge,
            default
        );

        Assert.Null(used);
        Assert.Equal(0, await f.AuditCountAsync(UsedCode));
        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.Equal(
            reason.ToString().ToUpperInvariant(),
            (await RejectionReasonsAsync(context)).Single().ToUpperInvariant()
        );
    }

    [Fact]
    public async Task ABlockedLoginNeverUsesAGrantOrWritesARow()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        AuthenticationAccount account = await f.AccountAsync();
        RememberedFactorAccess remembered = rig.Remembered(Office);

        RememberedFactorGrant? used = await remembered.TryUseAsync(
            f.Subject,
            secret,
            Allowed(),
            StrongAuthenticationMethods.Totp,
            Epoch(account),
            true,
            TimeSpan.FromDays(30),
            default
        );

        Assert.Null(used);
        Assert.Equal(0, await f.AuditCountAsync(UsedCode));
        Assert.Equal(0, await f.AuditCountAsync(RejectedCode));
    }

    [Fact]
    public async Task ARevocationThatCommitsBeforeTheUseWinsAndTheSecondFactorIsAsked()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        var racing = new RacingStore(rig.Store);
        Rig racer = new(f, store: racing);
        racing.AfterFind = async grant =>
            Assert.True(
                await rig.Store.RevokeAsync(grant, f.Clock.GetUtcNow())
            );

        LoginStep step = await racer.StartAsync(secret);

        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);
        Assert.Equal(0, await f.AuditCountAsync(UsedCode));
    }

    [Fact]
    public async Task ADeferredLoginUsesAGrantPresentedOnItsFinishRequest()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        SessionClient client = PasswordFixture.NewClient();
        string token = await DeferAsync(f, rig.Flow(Office), client);

        LoginStep step = await rig.Flow(Office)
            .FinishAsync(
                token,
                Start(client) with
                {
                    RememberedFactor = secret,
                }
            );

        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        Assert.NotNull(step.Grant!.Session.Authentication.RememberedFactorId);
    }

    [Fact]
    public async Task ADeferredLoginWithoutAGrantAsksForTheFactorAndOffersToRemember()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        Rig rig = new(f);
        SessionClient client = PasswordFixture.NewClient();
        string token = await DeferAsync(f, rig.Flow(Office), client);

        LoginStep step = await rig.Flow(Office)
            .FinishAsync(token, Start(client));

        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);
        Assert.True(step.RememberFactorOffered);
    }

    [Fact]
    public async Task AFinishThatRepeatsThePromptKeepsTheOffer()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        Rig rig = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep first = await rig.Flow(Office)
            .StartAsync(await VerifyAsync(f, client), Start(client));

        LoginStep again = await rig.Flow(Office)
            .FinishAsync(first.Continuation!, Start(client));

        Assert.True(first.RememberFactorOffered);
        Assert.True(again.RememberFactorOffered);
    }

    [Fact]
    public async Task ARefusedGrantLooksLikeNoGrantToTheClient()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        await rig.Store.RevokeAsync(
            await rig.GrantAsync(secret),
            f.Clock.GetUtcNow()
        );

        LoginStep withGrant = await rig.StartAsync(secret);
        LoginStep without = await rig.StartAsync(null);
        LoginStep unknown = await rig.StartAsync(AuthenticationRules.Token());

        foreach (LoginStep step in new[] { withGrant, unknown })
        {
            Assert.Equal(without.Status, step.Status);
            Assert.Equal(without.Methods, step.Methods);
            Assert.Equal(
                without.RememberFactorOffered,
                step.RememberFactorOffered
            );
            Assert.Null(step.Grant);
        }
    }

    [Fact]
    public async Task ASecretOfAnotherAccountIsRefusedUnderItsOwner()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        AuthenticationSubject other = new("cloud", TestUserIds.Of("user-2"));

        RememberedFactorGrant? used = await rig.Remembered(Office)
            .TryUseAsync(
                other,
                secret,
                Allowed(),
                StrongAuthenticationMethods.Totp,
                new(1, 1, 1),
                false,
                TimeSpan.FromDays(30),
                default
            );

        Assert.Null(used);
        Assert.Equal(1, await f.AuditCountAsync(RejectedCode));
        Assert.Equal(0, await f.AuditCountAsync(UsedCode));
    }

    [Fact]
    public async Task APasskeyCompletionIssuesWithItsOwnMethodAndARecoveryCompletionDoesNot()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        var counting = new RacingStore(new Rig(f).Store);
        Rig rig = new(f, store: counting);
        LoginAccessState state = Allowed();
        LoginEpoch epoch = Epoch(await f.AccountAsync());
        RememberedFactorAccess remembered = rig.Remembered(Office);

        RememberedFactorToken? recovery = await remembered.IssueAsync(
            f.Subject,
            epoch,
            state,
            StrongAuthenticationMethods.Recovery,
            f.Clock.GetUtcNow(),
            default
        );
        // The store was never asked: its own refusal is a second guard.
        Assert.Equal(0, counting.Issues);
        RememberedFactorToken? passkey = await remembered.IssueAsync(
            f.Subject,
            epoch,
            state,
            StrongAuthenticationMethods.Passkey,
            f.Clock.GetUtcNow(),
            default
        );

        Assert.Null(recovery);
        Assert.NotNull(passkey);
        Assert.Equal(
            StrongAuthenticationMethods.Passkey,
            (await rig.GrantAsync(passkey.Secret)).Method
        );
    }

    [Fact]
    public async Task AnyNetworkIssuesANetworkFreeGrantOutsideEveryZoneAndOnlyWithTheOption()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);

        // Without the option nothing is offered or issued outside the zone.
        Rig zoneOnly = new(f);
        (LoginStep none, string? noSecret) = await zoneOnly.TryIssueAsync(
            totp,
            Branch
        );
        Assert.False(none.RememberFactorOffered);
        Assert.Null(noSecret);
        f.Clock.Advance(TimeSpan.FromSeconds(31));

        Rig rig = new(f, anyNetwork: true);
        (LoginStep prompt, string secret) = await rig.IssueAsync(totp, Branch);

        Assert.Equal("anyNetwork", prompt.RememberFactorScope);
        RememberedFactorGrant grant = await rig.GrantAsync(secret);
        Assert.Null(grant.ZoneId);
        Assert.Null(grant.ZoneFingerprint);
        Assert.Equal(StrongAuthenticationMethods.Totp, grant.Method);
    }

    [Fact]
    public async Task AnyNetworkStillIssuesAZoneBoundGrantInsideAListedZone()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f, anyNetwork: true);

        (LoginStep prompt, string secret) = await rig.IssueAsync(totp);

        Assert.Equal("zone", prompt.RememberFactorScope);
        Assert.Equal("office", (await rig.GrantAsync(secret)).ZoneId);
    }

    [Fact]
    public async Task ANetworkFreeGrantIsHonoredOnAnyAddressAndAZoneBoundOneStillIsNot()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f, anyNetwork: true);
        (_, string free) = await rig.IssueAsync(totp, Branch);
        f.Clock.Advance(TimeSpan.FromSeconds(31));
        (_, string bound) = await rig.IssueAsync(totp);

        LoginStep fromElsewhere = await rig.StartAsync(free, "203.0.113.50");
        LoginStep boundOutside = await rig.StartAsync(bound, "203.0.113.50");

        Assert.Equal(LoginStepStatus.SignedIn, fromElsewhere.Status);
        Assert.NotNull(
            fromElsewhere.Grant!.Session.Authentication.RememberedFactorId
        );
        Assert.Null(
            fromElsewhere.Grant.Session.Authentication.RememberedFactorZoneId
        );
        Assert.Equal(LoginStepStatus.SecondFactorRequired, boundOutside.Status);
    }

    [Theory]
    [InlineData("revoked", RememberedFactorRejection.Policy)]
    [InlineData("expired", RememberedFactorRejection.Expired)]
    [InlineData("security-version", RememberedFactorRejection.Version)]
    [InlineData("credential-version", RememberedFactorRejection.Version)]
    [InlineData("not-allow", RememberedFactorRejection.Policy)]
    [InlineData("no-state", RememberedFactorRejection.Policy)]
    [InlineData("method-gone", RememberedFactorRejection.Policy)]
    [InlineData("option-off", RememberedFactorRejection.Policy)]
    [InlineData("excluded-role", RememberedFactorRejection.Policy)]
    public async Task EveryUseConditionStillHoldsForANetworkFreeGrant(
        string failure,
        RememberedFactorRejection reason
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig issuing = new(f, anyNetwork: true);
        (_, string secret) = await issuing.IssueAsync(totp, Branch);
        RememberedFactorGrant grant = await issuing.GrantAsync(secret);
        LoginEpoch epoch = Epoch(await f.AccountAsync());
        LoginAccessState? state = Allowed() with { RelaxationZoneId = null };
        StrongAuthenticationMethods offered = StrongAuthenticationMethods.Totp;
        Rig rig = failure switch
        {
            "option-off" => new(f, anyNetwork: false),
            "excluded-role" => new(
                f,
                anyNetwork: true,
                excluded: ["admin"],
                roles: ["admin"]
            ),
            _ => new(f, anyNetwork: true),
        };
        switch (failure)
        {
            case "revoked":
                Assert.True(
                    await issuing.Store.RevokeAsync(grant, f.Clock.GetUtcNow())
                );
                break;
            case "expired":
                f.Clock.Advance(TimeSpan.FromDays(8));
                break;
            case "security-version":
                epoch = epoch with
                {
                    SecurityVersion = epoch.SecurityVersion + 1,
                };
                break;
            case "credential-version":
                epoch = epoch with
                {
                    CredentialVersion = epoch.CredentialVersion + 1,
                };
                break;
            case "not-allow":
                state = state with
                {
                    Outcome = (int)AccessOutcome.RequireMultiFactor,
                };
                break;
            case "no-state":
                state = null;
                break;
            case "method-gone":
                offered = StrongAuthenticationMethods.Passkey;
                break;
        }

        RememberedFactorGrant? used = await rig.Remembered(Branch)
            .TryUseAsync(
                f.Subject,
                secret,
                state,
                offered,
                epoch,
                false,
                TimeSpan.FromDays(30),
                default
            );

        Assert.Null(used);
        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.Equal(
            reason.ToString().ToUpperInvariant(),
            (await RejectionReasonsAsync(context)).Single().ToUpperInvariant()
        );
    }

    [Fact]
    public async Task ANetworkFreeGrantIsOfferedButNeverIssuedToAnExcludedRoleOrAfterANonAllow()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig excluded = new(
            f,
            anyNetwork: true,
            excluded: ["admin"],
            roles: ["admin"]
        );
        (LoginStep one, string? secret) = await excluded.TryIssueAsync(
            totp,
            Branch
        );
        f.Clock.Advance(TimeSpan.FromSeconds(31));
        Rig strict = new(
            f,
            anyNetwork: true,
            rules:
            [
                AccessPolicyTestSupport.Rule(
                    "mfa-everywhere",
                    AccessOutcome.RequireMultiFactor
                ),
            ]
        );
        (LoginStep two, string? other) = await strict.TryIssueAsync(
            totp,
            Branch
        );

        Assert.Equal(
            RememberedFactorAccess.AnyNetworkScope,
            one.RememberFactorScope
        );
        Assert.Null(secret);
        Assert.Equal(
            RememberedFactorAccess.AnyNetworkScope,
            two.RememberFactorScope
        );
        Assert.Null(other);
        Assert.Equal(0, await f.AuditCountAsync(IssuedCode));
    }

    // RFC 0002, the offer before a session exists: the same answer for an
    // Allow, a RequireMultiFactor and a Deny the factor step will refuse,
    // and for a subject with an excluded role, so the prompt tells neither
    // the outcome nor the roles. Only the scope differs, by the address.
    [Theory]
    [InlineData(Office, false, RememberedFactorAccess.ZoneScope)]
    [InlineData(Office, true, RememberedFactorAccess.ZoneScope)]
    [InlineData(Branch, true, RememberedFactorAccess.AnyNetworkScope)]
    [InlineData(Branch, false, null)]
    public async Task TheOfferIsTheSameWhateverTheOutcomeAndTheRoles(
        string address,
        bool anyNetwork,
        string? scope
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        Rig[] rigs =
        [
            new(f, anyNetwork: anyNetwork),
            new(
                f,
                anyNetwork: anyNetwork,
                rules:
                [
                    AccessPolicyTestSupport.Rule(
                        "mfa-everywhere",
                        AccessOutcome.RequireMultiFactor
                    ),
                ]
            ),
            new(
                f,
                anyNetwork: anyNetwork,
                rules:
                [
                    AccessPolicyTestSupport.Rule(
                        "deny-everywhere",
                        AccessOutcome.Deny
                    ),
                ]
            ),
            new(
                f,
                anyNetwork: anyNetwork,
                excluded: ["admin"],
                roles: ["admin"]
            ),
        ];

        List<(LoginStepStatus, bool, string?)> seen = [];
        foreach (Rig rig in rigs)
        {
            SessionClient client = PasswordFixture.NewClient();
            LoginStep prompt = await rig.Flow(address)
                .StartAsync(await VerifyAsync(f, client), Start(client));
            seen.Add(
                (
                    prompt.Status,
                    prompt.RememberFactorOffered,
                    prompt.RememberFactorScope
                )
            );
            f.Clock.Advance(TimeSpan.FromSeconds(31));
        }

        Assert.Equal(
            (LoginStepStatus.SecondFactorRequired, scope is not null, scope),
            seen[0]
        );
        Assert.All(seen, one => Assert.Equal(seen[0], one));
    }

    [Fact]
    public async Task AGrantThatCannotBeIssuedOrARefusalRowThatCannotBeWrittenIsCountedAndReportedNeverAFailedLogin()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        List<string> reported = [];
        using var metrics = new AccessMetrics();
        Rig rig = new(
            f,
            store: new FailingIssueStore(new Rig(f).Store),
            onError: (operation, _) => reported.Add(operation)
        );

        (LoginStep prompt, string? secret) = await rig.TryIssueAsync(totp);

        Assert.True(prompt.RememberFactorOffered);
        Assert.Null(secret);
        Assert.Equal(["remembered_issue"], reported);
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=remembered_issue"),
            metrics.Seen
        );

        // A refused grant whose row cannot be written still asks for the
        // second factor.
        (_, string issued) = await new Rig(f).IssueAsync(totp);
        Rig refusing = new(
            f,
            store: new FailingIssueStore(new Rig(f).Store)
            {
                FailRejections = true,
            },
            onError: (operation, _) => reported.Add(operation)
        );
        LoginStep step = await refusing.StartAsync(issued, Branch);

        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);
        Assert.Equal(["remembered_issue", "remembered_rejected"], reported);
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=remembered_rejected"),
            metrics.Seen
        );
    }

    [Fact]
    public async Task ARetryOfARememberedLoginReturnsTheSameSessionWithoutASecondUse()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);
        (_, string secret) = await rig.IssueAsync(totp);
        SessionClient client = PasswordFixture.NewClient();
        LoginStart start = Start(client) with { RememberedFactor = secret };

        LoginStep first = await rig.Flow(Office)
            .StartAsync(await VerifyAsync(f, client), start);
        // The lost response is resent on the continuation it carried, with
        // the same requestId.
        LoginStep again = await rig.Flow(Office)
            .FinishAsync(first.Continuation!, start);

        Assert.Equal(LoginStepStatus.SignedIn, first.Status);
        Assert.Equal(LoginStepStatus.SignedIn, again.Status);
        Assert.True(again.Grant!.Replayed);
        Assert.Equal(first.Grant!.Session.Id, again.Grant.Session.Id);
        Assert.Equal(1, await f.AuditCountAsync(UsedCode));
    }

    [Fact]
    public async Task AStoreThatFailsToIssueNeverFailsTheLogin()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f, store: new FailingIssueStore(new Rig(f).Store));

        (LoginStep prompt, string? secret) = await rig.TryIssueAsync(totp);

        Assert.True(prompt.RememberFactorOffered);
        Assert.Null(secret);
    }

    [Fact]
    public async Task TheSecretIsStoredOnlyAsItsHashAndNeverPrinted()
    {
        await using PasswordFixture f = await FixtureAsync();
        string totp = await SeedFactorsAsync(f);
        Rig rig = new(f);

        (_, string secret) = await rig.IssueAsync(totp);

        await using PasswordContext context = f.Factory.CreateDbContext();
        string stored = await context
            .Set<RememberedFactorRecord>()
            .Select(row => row.SecretHash)
            .SingleAsync();
        Assert.Equal(RememberedFactorAccess.Hash(secret), stored);
        Assert.NotEqual(secret, stored);
        Assert.DoesNotContain(
            secret,
            new RememberedFactorIssued(
                secret,
                DateTimeOffset.UnixEpoch
            ).ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            secret,
            (
                Start(PasswordFixture.NewClient()) with
                {
                    RememberedFactor = secret,
                }
            ).ToString(),
            StringComparison.Ordinal
        );
    }

    // The state of a login whose every step was inside the listed office.
    private static LoginAccessState Allowed() =>
        new((int)AccessOutcome.Allow, null, null, "office", "office");

    private static async Task<List<string>> RejectionReasonsAsync(
        PasswordContext context
    ) =>
        await (
            from detail in context.Set<AuthenticationAuditAccessRecord>()
            where detail.Kind == "remembered-rejected"
            select detail.Reason!
        ).ToListAsync();

    // One login host over the fixture with the relaxation on: the host zones
    // office (listed) and branch, the access of each request built for the
    // address the step came from.
    private sealed class Rig
    {
        private readonly PasswordFixture _f;
        private readonly Harness _harness;
        private readonly ImmutableArray<string> _excluded;
        private readonly ISecuritySignalWriter? _signals;
        private readonly AuthenticationPolicyEvaluator? _principals;
        private readonly bool _enabled;
        private readonly bool _anyNetwork;
        private readonly Action<string, Exception>? _onError;

        public IRememberedFactorStore Store { get; }

        public AccessPolicySnapshot Snapshot { get; }

        public Rig(
            PasswordFixture f,
            bool wide = false,
            string[]? listed = null,
            string officeNetwork = "198.51.100.0/24",
            AccessRule[]? rules = null,
            string[]? excluded = null,
            string[]? roles = null,
            bool enabled = true,
            bool anyNetwork = false,
            IRememberedFactorStore? store = null,
            ISecuritySignalWriter? signals = null,
            Action<string, Exception>? onError = null
        )
        {
            _f = f;
            _onError = onError;
            _harness = new(f);
            _excluded = excluded is null ? [] : [.. excluded];
            _signals = signals;
            _enabled = enabled;
            _anyNetwork = anyNetwork;
            Store = store
                ?? new EfRememberedFactorStore<PasswordContext>(
                    f.Factory,
                    f.StateProtector,
                    time: f.Clock
                );
            Snapshot = AccessPolicySnapshot.Create(
                [
                    .. wide
                        ? new[]
                        {
                            AccessPolicyTestSupport.Zone(
                                "wide",
                                "198.51.0.0/16"
                            ),
                        }
                        : [],
                    AccessPolicyTestSupport.Zone("office", officeNetwork),
                    AccessPolicyTestSupport.Zone("branch", "192.0.2.0/24"),
                ],
                rules is null ? [] : [.. rules],
                [],
                null,
                AccessPolicyTestSupport.Options(),
                null,
                listed is null ? ["office"] : [.. listed]
            );
            if (roles is not null)
            {
                var facts = new IdentityFactsSource();
                facts.Principals[f.Subject] = new(f.Subject, [.. roles]);
                _principals = new(
                    facts,
                    f.Store,
                    Options.Create(new TasselliIdentityOptions()),
                    f.Services.GetRequiredService<
                        IOptions<StrongAuthenticationOptions>
                    >(),
                    Options.Create(
                        new InteractiveSessionOptions
                        {
                            Authority = "cloud",
                            ApplicationId = "test-product",
                        }
                    ),
                    f.Clock,
                    null
                );
            }
        }

        // The flow of one request from the address; no address means a
        // request with no access policy at all.
        public LoginFlowService Flow(string? address) =>
            address is null
                ? _harness.Flow
                : _harness.With(Login(address), Remembered(address));

        public RememberedFactorAccess Remembered(string address) =>
            new(
                Login(address),
                _enabled
                    ? new RememberedFactorSettings(
                        TimeSpan.FromDays(7),
                        _excluded,
                        10,
                        _anyNetwork
                    )
                    : null,
                Store,
                _principals,
                _f.Clock,
                _signals,
                _onError
            );

        public Task<LoginStep> StartAsync(
            string? secret,
            string address = Office
        )
        {
            SessionClient client = PasswordFixture.NewClient();
            return StartCoreAsync(client, secret, address);
        }

        // Password, the TOTP with the choice to remember, and the secret.
        public async Task<(LoginStep Prompt, string Secret)> IssueAsync(
            string totp,
            string address = Office
        )
        {
            (LoginStep prompt, string? secret) = await TryIssueAsync(
                totp,
                address
            );
            Assert.NotNull(secret);
            return (prompt, secret);
        }

        public async Task<(LoginStep Prompt, string? Secret)> TryIssueAsync(
            string totp,
            string address = Office
        )
        {
            SessionClient client = PasswordFixture.NewClient();
            LoginStep prompt = await Flow(address)
                .StartAsync(await VerifyAsync(_f, client), Start(client));
            LoginStep step = await Flow(address)
                .CompleteSecondFactorAsync(
                    prompt.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    Code(_f, totp),
                    Start(client) with
                    {
                        RememberFactor = true,
                    }
                );
            Assert.Equal(LoginStepStatus.SignedIn, step.Status);
            _f.Clock.Advance(TimeSpan.FromSeconds(31));
            return (prompt, step.RememberedFactor?.Secret);
        }

        public async Task<RememberedFactorGrant> GrantAsync(string secret) =>
            (
                await Store.FindAsync(
                    RememberedFactorAccess.Hash(secret),
                    default
                )
            )!;

        private async Task<LoginStep> StartCoreAsync(
            SessionClient client,
            string? secret,
            string address = Office
        ) =>
            await Flow(address)
                .StartAsync(
                    await VerifyAsync(_f, client),
                    Start(client) with
                    {
                        RememberedFactor = secret,
                    }
                );

        private LoginAccess Login(string address) =>
            new(
                new StepContext(IPAddress.Parse(address)),
                new AccessPolicyEvaluator(Snapshot),
                _principals,
                DispatchProxy.Create<IStrongAuthenticationStore, NoStore>(),
                "cloud",
                StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Passkey,
                StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Passkey,
                _f.Clock,
                _signals,
                snapshot: Snapshot
            );
    }

    // Revokes between the find and the use, as a concurrent DELETE would.
    private sealed class RacingStore(IRememberedFactorStore inner)
        : IRememberedFactorStore
    {
        public Func<RememberedFactorGrant, Task>? AfterFind { get; set; }

        public int Issues { get; private set; }

        public Task<RememberedFactorGrant> IssueAsync(
            RememberedFactorIssue issue,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        )
        {
            Issues++;
            return inner.IssueAsync(issue, now, cancellationToken);
        }

        public async Task<RememberedFactorGrant?> FindAsync(
            string secretHash,
            CancellationToken cancellationToken = default
        )
        {
            RememberedFactorGrant? grant = await inner.FindAsync(
                secretHash,
                cancellationToken
            );
            if (grant is not null && AfterFind is { } hook)
            {
                await hook(grant);
            }
            return grant;
        }

        public Task<RememberedFactorGrant?> FindByIdAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => inner.FindByIdAsync(id, cancellationToken);

        public Task<bool> RecordUsedAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.RecordUsedAsync(grant, now, cancellationToken);

        public Task RecordRejectedAsync(
            RememberedFactorGrant grant,
            RememberedFactorRejection reason,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.RecordRejectedAsync(grant, reason, now, cancellationToken);

        public Task<bool> RevokeAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.RevokeAsync(grant, now, cancellationToken);

        public Task<int> RevokeAllAsync(
            AuthenticationSubject subject,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.RevokeAllAsync(subject, now, cancellationToken);

        public Task<int> PurgeAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.PurgeAsync(now, cancellationToken);
    }

    private sealed class FailingIssueStore(IRememberedFactorStore inner)
        : IRememberedFactorStore
    {
        public bool FailRejections { get; init; }

        public Task<RememberedFactorGrant> IssueAsync(
            RememberedFactorIssue issue,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new InvalidOperationException("The store is down.");

        public Task<RememberedFactorGrant?> FindAsync(
            string secretHash,
            CancellationToken cancellationToken = default
        ) => inner.FindAsync(secretHash, cancellationToken);

        public Task<RememberedFactorGrant?> FindByIdAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => inner.FindByIdAsync(id, cancellationToken);

        public Task<bool> RecordUsedAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.RecordUsedAsync(grant, now, cancellationToken);

        public Task RecordRejectedAsync(
            RememberedFactorGrant grant,
            RememberedFactorRejection reason,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) =>
            FailRejections
                ? throw new InvalidOperationException("The store is down.")
                : inner.RecordRejectedAsync(
                    grant,
                    reason,
                    now,
                    cancellationToken
                );

        public Task<bool> RevokeAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.RevokeAsync(grant, now, cancellationToken);

        public Task<int> RevokeAllAsync(
            AuthenticationSubject subject,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.RevokeAllAsync(subject, now, cancellationToken);

        public Task<int> PurgeAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => inner.PurgeAsync(now, cancellationToken);
    }
}
