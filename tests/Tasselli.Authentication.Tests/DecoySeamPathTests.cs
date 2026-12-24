using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Section 5.3 of the detection design: the attempt seam of the paths other
// than the password step and the session backstop. Each row runs through the
// real stores and routes with a decoy and without one, and the decoy answer
// is compared with the answer of the branch it imitates.
public sealed partial class DecoySeamPathTests
{
    private const string DecoyLogin = "decoy@example.test";
    private const string NewPassword = "a brand new passphrase";
    private static readonly AuthenticationSubject DecoySubject = new(
        "cloud",
        TestUserIds.Of("decoy-1")
    );

    // Second factor.

    [Fact]
    public async Task ADecoySecondFactorIsRefusedAsAWrongCodeEvenWhenTheCodeIsRight()
    {
        // Without a decoy: the wrong code is refused and the right one signs in.
        var plain = new Detection();
        await using LoginHost baseline = await LoginHost.StartAsync(
            services: plain.Register
        );
        string secret = await baseline.SeedFactorsAsync();
        LoginClient first = await baseline.ClientAsync(SessionProfile.Browser);
        string continuation = await ContinuationAsync(first);
        Answer wrong = await ReadAsync(
            await first.SecondFactorAsync(
                "totp",
                continuation,
                baseline.Code(secret, -20),
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal(HttpStatusCode.BadRequest, wrong.Status);
        Assert.Contains("Authentication.InvalidProof", wrong.Body);
        string[] wrongCodes = await AuditCodesAsync(baseline.F);
        Answer right = await ReadAsync(
            await first.SecondFactorAsync(
                "totp",
                continuation,
                baseline.Code(secret),
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal(HttpStatusCode.OK, right.Status);
        Assert.Contains("signedIn", right.Body);
        Assert.Empty(plain.Attempts.Attempts);

        // With a decoy: the continuation came from a path that missed it.
        var detection = new Detection();
        await using LoginHost host = await LoginHost.StartAsync(
            services: detection.Register
        );
        string decoySecret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        string decoyContinuation = await ContinuationAsync(client);
        DecoyEntry entry = detection.Catalog.AddAccount(
            host.F.Subject,
            DecoyLogin
        );

        // A valid code first: it leaves the rows of a wrong real code.
        Answer decoyRight = await ReadAsync(
            await client.SecondFactorAsync(
                "totp",
                decoyContinuation,
                host.Code(decoySecret),
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal(wrong, decoyRight);
        // The one difference left: the verifier records Verified for the
        // valid code where a wrong one records VerificationRejected.
        Assert.Equal(wrongCodes, AsRejected(await AuditCodesAsync(host.F)));
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.SecondFactor,
            AuthenticationAttemptOutcome.ProofVerified,
            entry,
            host.F.Subject
        );

        detection.Attempts.Attempts.Clear();
        Answer decoyWrong = await ReadAsync(
            await client.SecondFactorAsync(
                "totp",
                decoyContinuation,
                host.Code(decoySecret, -20),
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal(wrong, decoyWrong);
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.SecondFactor,
            AuthenticationAttemptOutcome.Rejected,
            entry,
            host.F.Subject
        );
        // No session exists for the decoy.
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.SessionCreated")
        );
    }

    // Email link request.

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADecoyEmailLinkRequestAnswersAsAnyRequestAndSendsNothing(
        bool resolverKnowsIt
    )
    {
        // The baseline: a known login gets its intent and its mail.
        var plainMailer = new EmailLinkLoginTests.LinkMailer();
        var plain = new Detection();
        await using LoginHost baseline = await StartEmailAsync(
            plainMailer,
            plain
        );
        LoginClient other = await baseline.ClientAsync(SessionProfile.Browser);
        Answer known = await ReadAsync(
            await other.PostAsync(
                other.Path("/email-link"),
                new { login = LoginHostDefaults.Login }
            )
        );
        Assert.Single(plainMailer.Links);
        Assert.Empty(plain.Attempts.Attempts);

        var mailer = new EmailLinkLoginTests.LinkMailer();
        var detection = new Detection();
        await using LoginHost host = await StartEmailAsync(mailer, detection);
        AuthenticationSubject subject = resolverKnowsIt
            ? host.F.Subject
            : DecoySubject;
        string login = resolverKnowsIt ? LoginHostDefaults.Login : DecoyLogin;
        DecoyEntry entry = detection.Catalog.AddAccount(subject, login);
        string[] before = await AuditCodesAsync(host.F);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        Answer decoy = await ReadAsync(
            await client.PostAsync(client.Path("/email-link"), new { login })
        );

        Assert.Equal(known, decoy);
        Assert.Empty(mailer.Links);
        Assert.Equal(0, await IntentsAsync(host.R.Intents));
        Assert.Equal(before, await AuditCodesAsync(host.F));
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.EmailLinkRequest,
            AuthenticationAttemptOutcome.Requested,
            entry,
            resolverKnowsIt ? subject : null
        );
    }

    // Email link complete.

    [Fact]
    public async Task ADecoyEmailLinkIsRefusedLikeAnyMatchedFailedLink()
    {
        // The baseline: a matched link that no longer redeems.
        var plainMailer = new EmailLinkLoginTests.LinkMailer();
        var plain = new Detection();
        await using LoginHost baseline = await StartEmailAsync(
            plainMailer,
            plain
        );
        await baseline.SeedAsync();
        LoginClient stale = await baseline.ClientAsync(SessionProfile.Browser);
        await RequestLinkAsync(stale);
        await baseline.SeedAsync();
        Answer refused = await ReadAsync(
            await CompleteLinkAsync(stale, plainMailer.Links.Last().Token)
        );
        Assert.Equal(HttpStatusCode.BadRequest, refused.Status);
        Assert.Contains("Authentication.InvalidProof", refused.Body);
        Assert.Equal(
            1,
            await baseline.F.AuditCountAsync("Authentication.EmailLinkRejected")
        );
        // The baseline reseeded the account to stale the link.
        string[] baselineCodes =
        [
            .. (await AuditCodesAsync(baseline.F)).Where(code =>
                !code.StartsWith(
                    "Authentication.PasswordSet",
                    StringComparison.Ordinal
                )
            ),
        ];

        // A link a node without detection mailed to the decoy.
        var mailer = new EmailLinkLoginTests.LinkMailer();
        var detection = new Detection();
        await using LoginHost host = await StartEmailAsync(mailer, detection);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        await RequestLinkAsync(client);
        DecoyEntry entry = detection.Catalog.AddAccount(
            host.F.Subject,
            DecoyLogin
        );

        Answer decoy = await ReadAsync(
            await CompleteLinkAsync(client, mailer.Links.Last().Token)
        );

        Assert.Equal(refused, decoy);
        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.EmailLinkRejected")
        );
        Assert.Equal(
            baselineCodes,
            (await AuditCodesAsync(host.F)).Where(code =>
                !code.StartsWith(
                    "Authentication.PasswordSet",
                    StringComparison.Ordinal
                )
            )
        );
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.SessionCreated")
        );
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.EmailLinkComplete,
            AuthenticationAttemptOutcome.ProofVerified,
            entry,
            host.F.Subject
        );
    }

    // Reset request.

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADecoyResetRequestAnswersAsAnyRequestAndSendsNothing(
        bool resolverKnowsIt
    )
    {
        var plain = new Detection();
        await using LoginHost baseline = await LoginHost.StartAsync(
            services: plain.Register,
            reset: true
        );
        await baseline.SeedAsync();
        LoginClient other = await baseline.ClientAsync(SessionProfile.Browser);
        Answer known = await ReadAsync(
            await other.PostAsync(
                other.ResetPath("/request"),
                new { login = LoginHostDefaults.Login }
            )
        );
        Assert.Single(baseline.R.Mailer.Links);
        Assert.Empty(plain.Attempts.Attempts);

        var detection = new Detection();
        await using LoginHost host = await LoginHost.StartAsync(
            services: detection.Register,
            reset: true
        );
        await host.SeedAsync();
        AuthenticationSubject subject = resolverKnowsIt
            ? host.F.Subject
            : DecoySubject;
        string login = resolverKnowsIt ? LoginHostDefaults.Login : DecoyLogin;
        DecoyEntry entry = detection.Catalog.AddAccount(subject, login);
        string[] before = await AuditCodesAsync(host.F);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        Answer decoy = await ReadAsync(
            await client.PostAsync(client.ResetPath("/request"), new { login })
        );

        Assert.Equal(known, decoy);
        Assert.Empty(host.R.Mailer.Links);
        Assert.Equal(0, await IntentsAsync(host.R.Intents));
        Assert.Equal(before, await AuditCodesAsync(host.F));
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.ResetRequest,
            AuthenticationAttemptOutcome.Requested,
            entry,
            resolverKnowsIt ? subject : null
        );
    }

    // Reset complete.

    [Fact]
    public async Task ADecoyResetLinkAnswersAsAnUnresolvablePrincipalAndWritesNothing()
    {
        // The baseline: the link is spent and the principal does not resolve.
        var plain = new Detection();
        await using LoginHost baseline = await LoginHost.StartAsync(
            services: plain.Register,
            reset: true
        );
        await baseline.SeedAsync();
        LoginClient other = await baseline.ClientAsync(SessionProfile.Browser);
        string spent = await baseline.LinkAsync(other);
        baseline.Facts.Principals[baseline.F.Subject] = null;
        Answer invalid = await ReadAsync(
            await other.PostAsync(
                other.ResetPath("/complete"),
                new { token = spent, newPassword = NewPassword }
            )
        );
        Assert.Equal(HttpStatusCode.BadRequest, invalid.Status);
        Assert.Contains("Authentication.InvalidProof", invalid.Body);
        string[] baselineCodes = await AuditCodesAsync(baseline.F);

        var detection = new Detection();
        await using LoginHost host = await LoginHost.StartAsync(
            services: detection.Register,
            reset: true
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        string token = await host.LinkAsync(client);
        DecoyEntry entry = detection.Catalog.AddAccount(
            host.F.Subject,
            DecoyLogin
        );

        Answer decoy = await ReadAsync(
            await client.PostAsync(
                client.ResetPath("/complete"),
                new { token, newPassword = NewPassword }
            )
        );

        Assert.Equal(invalid, decoy);
        Assert.Equal(baselineCodes, await AuditCodesAsync(host.F));
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.PasswordReset")
        );
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.ResetComplete,
            AuthenticationAttemptOutcome.ProofVerified,
            entry,
            host.F.Subject
        );
        // The link is spent: a second try is the answer of a spent link.
        Answer again = await ReadAsync(
            await client.PostAsync(
                client.ResetPath("/complete"),
                new { token, newPassword = NewPassword }
            )
        );
        Assert.Equal(HttpStatusCode.BadRequest, again.Status);
        Assert.Single(detection.Attempts.Attempts);
    }

    // Passkey login.

    [Fact]
    public async Task ADecoyPasskeyIsReportedAndEndsInAnInvalidSession()
    {
        var plain = new Detection();
        await using LoginHost baseline = await PasskeyHostAsync(plain);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollAsync(baseline, device);
        Answer known = await PasskeyLoginAsync(baseline, device);
        Assert.Equal(HttpStatusCode.OK, known.Status);
        Assert.Contains("\"session\"", known.Body);
        Assert.Empty(plain.Attempts.Attempts);

        var detection = new Detection();
        await using LoginHost host = await PasskeyHostAsync(detection);
        using var other = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollAsync(host, other);
        DecoyEntry entry = detection.Catalog.AddAccount(
            host.F.Subject,
            DecoyLogin
        );

        Answer decoy = await PasskeyLoginAsync(host, other);

        // This path answers as before and the session backstop refuses the
        // session minted for the decoy, as it refuses an unknown proof.
        Assert.Equal(HttpStatusCode.Unauthorized, decoy.Status);
        Assert.Contains("Authentication.InvalidSession", decoy.Body);
        AuthenticationAttempt[] attempts = [.. detection.Attempts.Attempts];
        Assert.Equal(2, attempts.Length);
        AssertDecoy(
            attempts[0],
            AuthenticationAttemptMethod.Passkey,
            AuthenticationAttemptOutcome.ProofVerified,
            entry,
            host.F.Subject
        );
        AssertDecoy(
            attempts[1],
            AuthenticationAttemptMethod.SessionStart,
            AuthenticationAttemptOutcome.ProofVerified,
            entry,
            host.F.Subject
        );
    }

    [Fact]
    public async Task ADecoyPasskeyRefusedAfterItsAssertionIsReportedAsRejected()
    {
        var detection = new Detection();
        await using LoginHost host = await PasskeyHostAsync(detection);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollAsync(host, device);
        DecoyEntry entry = detection.Catalog.AddAccount(
            host.F.Subject,
            DecoyLogin
        );
        // The policy read after the assertion verified finds no facts.
        host.Facts.Principals.Remove(host.F.Subject);

        Answer refused = await PasskeyLoginAsync(host, device);

        Assert.NotEqual(HttpStatusCode.OK, refused.Status);
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.Passkey,
            AuthenticationAttemptOutcome.Rejected,
            entry,
            host.F.Subject
        );
    }

    // Passkey second factor.

    [Fact]
    public async Task ADecoyPasskeySecondFactorIsRefusedAsAFailedAssertion()
    {
        var plain = new Detection();
        await using LoginHost baseline = await PasskeyHostAsync(plain);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollAsync(baseline, device);
        // A failed assertion: the answer of the branch the decoy imitates.
        Answer failed = await PasskeySecondFactorAsync(baseline, device, false);
        Assert.Equal(HttpStatusCode.BadRequest, failed.Status);
        Assert.Contains("Authentication.InvalidProof", failed.Body);
        string[] failedCodes = await AuditCodesAsync(baseline.F);
        Answer signedIn = await PasskeySecondFactorAsync(
            baseline,
            device,
            true
        );
        Assert.Equal(HttpStatusCode.OK, signedIn.Status);
        Assert.Contains("signedIn", signedIn.Body);
        Assert.Empty(plain.Attempts.Attempts);
        Assert.Equal(
            baseline.F.Clock.GetUtcNow(),
            await LastUseAsync(baseline)
        );

        var detection = new Detection();
        await using LoginHost host = await PasskeyHostAsync(detection);
        using var other = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollAsync(host, other);
        int sessions = await host.F.AuditCountAsync(
            "Authentication.SessionCreated"
        );
        DecoyEntry? entry = null;

        Answer decoy = await PasskeySecondFactorAsync(host, other, true, () =>
            entry = detection.Catalog.AddAccount(host.F.Subject, DecoyLogin)
        );

        Assert.Equal(failed, decoy);
        Assert.Equal(failedCodes, AsRejected(await AuditCodesAsync(host.F)));
        // A check that mints no proof is not a use, and keeps the earlier one.
        Assert.Null(await LastUseAsync(host));
        DateTimeOffset? used = await LastUseAsync(baseline);
        baseline.F.Clock.Advance();
        await PasskeySecondFactorAsync(baseline, device, true, () =>
            plain.Catalog.AddAccount(baseline.F.Subject, DecoyLogin)
        );
        Assert.Equal(used, await LastUseAsync(baseline));
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.SecondFactor,
            AuthenticationAttemptOutcome.ProofVerified,
            entry!,
            host.F.Subject
        );

        // A rejected assertion for a decoy is reported as well.
        var rejecting = new Detection();
        await using LoginHost second = await PasskeyHostAsync(rejecting);
        using var third = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollAsync(second, third);
        DecoyEntry? rejectedEntry = null;
        Answer rejected = await PasskeySecondFactorAsync(
            second,
            third,
            false,
            () =>
                rejectedEntry = rejecting.Catalog.AddAccount(
                    second.F.Subject,
                    DecoyLogin
                )
        );
        Assert.Equal(failed, rejected);
        AssertDecoy(
            Single(rejecting),
            AuthenticationAttemptMethod.SecondFactor,
            AuthenticationAttemptOutcome.Rejected,
            rejectedEntry!,
            second.F.Subject
        );
        Assert.Equal(
            sessions,
            await host.F.AuditCountAsync("Authentication.SessionCreated")
        );
    }

    // Staff reset.

    [Fact]
    public async Task AStaffResetOfADecoySkipsOnlyTheLinkAndTheMail()
    {
        var plain = new Detection();
        var plainEvents = new EventSink();
        await using var baseline = new ResetFixture(more: services =>
        {
            plain.Register(services);
            services.AddSingleton<ISecurityEventObserver>(plainEvents);
        });
        await baseline.InitializeAsync();
        await baseline.F.SeedAsync();
        await baseline.Reset.IssueForSubjectAsync(
            baseline.F.Subject,
            "staff:42"
        );
        Assert.Single(baseline.Mailer.Links);
        Assert.Equal(1, await IntentsAsync(baseline.Intents));
        string[] baselineCodes = await AuditCodesAsync(baseline.F);
        Assert.Empty(plain.Attempts.Attempts);

        var detection = new Detection();
        var events = new EventSink();
        await using var r = new ResetFixture(more: services =>
        {
            detection.Register(services);
            services.AddSingleton<ISecurityEventObserver>(events);
        });
        await r.InitializeAsync();
        await r.F.SeedAsync();
        DecoyEntry entry = detection.Catalog.AddAccount(
            r.F.Subject,
            DecoyLogin
        );

        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");

        Assert.Empty(r.Mailer.Links);
        Assert.Equal(0, await IntentsAsync(r.Intents));
        // The trail records that staff issued a reset, as for any subject.
        Assert.Equal(baselineCodes, await AuditCodesAsync(r.F));
        Assert.Equal(
            plainEvents.Events.Select(e => (e.Kind, e.ActorKey)),
            events.Events.Select(e => (e.Kind, e.ActorKey))
        );
        Assert.Contains(events.Events, e =>
            e.Kind == SecurityEventKind.PasswordResetIssued
            && e.ActorKey == "staff:42"
        );
        AuthenticationAttempt attempt = Single(detection);
        AssertDecoy(
            attempt,
            AuthenticationAttemptMethod.StaffReset,
            AuthenticationAttemptOutcome.Requested,
            entry,
            r.F.Subject
        );
        Assert.Equal("staff:42", attempt.ActorKey);
    }

    // API credential.

    [Fact]
    public async Task ADecoyCredentialIsDeniedEvenWithAProductRowAndThePlantedSecret()
    {
        var detection = new Detection();
        var store = new Credentials();
        CredentialService plain = store.Service();
        CredentialService gated = store.Service(detection);
        IssuedCredential issued = await store.IssueAsync(
            plain,
            CredentialKind.PersonalAccessToken
        );
        // Without a catalog the row authenticates; this is the product row a
        // decoy credential may have.
        await plain.AuthenticateAsync(issued.Secret, "api", store.Ip);
        await gated.AuthenticateAsync(issued.Secret, "api", store.Ip);
        Assert.Empty(detection.Attempts.Attempts);

        // An unknown selector: Denied, no attempt.
        string unknown =
            "fpat_" + Guid.NewGuid().ToString("N") + "." + new string('a', 43);
        CredentialException baseline =
            await Assert.ThrowsAsync<CredentialException>(() =>
                gated.AuthenticateAsync(unknown, "api", store.Ip)
            );
        Assert.Empty(detection.Attempts.Attempts);

        // The planted secret is the registry's: Denied, the same answer.
        DecoyEntry entry = detection.Catalog.AddCredential(
            issued.Id,
            issued.Secret
        );
        CredentialException matched =
            await Assert.ThrowsAsync<CredentialException>(() =>
                gated.AuthenticateAsync(issued.Secret, "api", store.Ip)
            );
        Assert.Equal(baseline.Message, matched.Message);
        AuthenticationAttempt hit = Single(detection);
        AssertDecoy(
            hit,
            AuthenticationAttemptMethod.ApiCredential,
            AuthenticationAttemptOutcome.ProofVerified,
            entry,
            null
        );
        Assert.True(hit.SecretMatched);

        // A wrong secret under the decoy selector: Denied, reported High.
        detection.Attempts.Attempts.Clear();
        string wrong =
            issued.Secret[..^1] + (issued.Secret[^1] == 'a' ? 'b' : 'a');
        CredentialException other =
            await Assert.ThrowsAsync<CredentialException>(() =>
                gated.AuthenticateAsync(wrong, "api", store.Ip)
            );
        Assert.Equal(baseline.Message, other.Message);
        AuthenticationAttempt miss = Single(detection);
        Assert.False(miss.SecretMatched);
        Assert.Equal(AuthenticationAttemptOutcome.Rejected, miss.Outcome);

        // Expired, the decoy still fires.
        detection.Attempts.Attempts.Clear();
        store.Now = store.Now.AddDays(5);
        await Assert.ThrowsAsync<CredentialException>(() =>
            gated.AuthenticateAsync(issued.Secret, "api", store.Ip)
        );
        Assert.True(Single(detection).SecretMatched);

        // The registry may hold the secret part only.
        var bare = new Detection();
        store.Now = store.Now.AddDays(-5);
        bare.Catalog.AddCredential(issued.Id, issued.Secret[(5 + 33)..]);
        await Assert.ThrowsAsync<CredentialException>(() =>
            store
                .Service(bare)
                .AuthenticateAsync(issued.Secret, "api", store.Ip)
        );
        Assert.True(Single(bare).SecretMatched);
    }

    [Theory]
    [InlineData("192.0.2.17", "ip:192.0.2.17")]
    [InlineData("::ffff:192.0.2.17", "ip:192.0.2.17")]
    [InlineData("2001:db8:0:1:2:3:4:5", "ip:2001:db8:0:1::/64")]
    [InlineData(null, null)]
    public async Task ADecoyCredentialIsReportedWithTheNetworkOfItsCaller(
        string? address,
        string? partition
    )
    {
        var detection = new Detection();
        var store = new Credentials();
        IssuedCredential issued = await store.IssueAsync(
            store.Service(),
            CredentialKind.PersonalAccessToken
        );
        detection.Catalog.AddCredential(issued.Id, issued.Secret);

        await Assert.ThrowsAsync<CredentialException>(() =>
            store
                .Service(detection)
                .AuthenticateAsync(
                    issued.Secret,
                    "api",
                    address is null ? null : IPAddress.Parse(address)
                )
        );

        Assert.Equal(partition, Single(detection).NetworkPartition);
    }

    // OIDC: CompleteLoginAsync is the entry of the callback and the native
    // bridge; the registration path shares ContinueAsync with it.

    [Fact]
    public async Task ADecoyOidcSubjectIsRejectedWithTheRowOfAnyRejectedLogin()
    {
        // The baseline: a provider identity Tasselli refuses.
        var plain = new Detection();
        await using LoginHost off = await LoginHost.StartAsync(
            identity: options => options.LoginMethods = LoginMethods.Password,
            services: services =>
            {
                plain.Register(services);
                services.AddSingleton<ILoginProviderLinks>(new Links(null));
            }
        );
        InvalidOperationException refused =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                CompleteAsync(off, "owner@example.test", true)
            );
        Assert.Equal("Authentication.ExternalRejected", refused.Message);
        Assert.Equal(
            1,
            await off.F.AuditCountAsync("Authentication.ExternalLoginRejected")
        );
        string[] baselineCodes = await AuditCodesAsync(off.F);

        var detection = new Detection();
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
                options.LoginMethods |= LoginMethods.ExternalProvider,
            services: services =>
            {
                detection.Register(services);
                services.AddSingleton<ILoginProviderLinks>(
                    new Links(
                        new AccountResolution(
                            DecoySubject,
                            AccountResolutionStatus.Active
                        )
                    )
                );
            }
        );
        DecoyEntry entry = detection.Catalog.AddAccount(
            DecoySubject,
            DecoyLogin
        );

        InvalidOperationException decoy =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                CompleteAsync(host, "owner@example.test", true)
            );

        Assert.Equal(refused.Message, decoy.Message);
        Assert.Equal(refused.GetType(), decoy.GetType());
        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.ExternalLoginRejected")
        );
        Assert.Equal(baselineCodes, await AuditCodesAsync(host.F));
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.ExternalProvider,
            AuthenticationAttemptOutcome.Rejected,
            entry,
            DecoySubject
        );
    }

    [Fact]
    public async Task ADecoyOidcEmailChangesNothingForTheCaller()
    {
        var plain = new Detection();
        await using LoginHost baseline = await UnlinkedHostAsync(plain);
        HttpContext known = await CompleteAsync(
            baseline,
            "owner@example.test",
            true
        );
        Assert.Empty(plain.Attempts.Attempts);

        var detection = new Detection();
        await using LoginHost host = await UnlinkedHostAsync(detection);
        DecoyEntry entry = detection.Catalog.AddAccount(
            DecoySubject,
            DecoyLogin
        );
        HttpContext decoy = await CompleteAsync(host, DecoyLogin, true);

        // The same outcome cookie and the same row as any unlinked identity.
        Assert.Equal(
            known.Response.Headers.SetCookie.Select(CookieName),
            decoy.Response.Headers.SetCookie.Select(CookieName)
        );
        Assert.NotEqual(0, decoy.Response.Headers.SetCookie.Count);
        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.ExternalLoginRejected")
        );
        Assert.Equal(
            await AuditCodesAsync(baseline.F),
            await AuditCodesAsync(host.F)
        );
        AssertDecoy(
            Single(detection),
            AuthenticationAttemptMethod.ExternalProvider,
            AuthenticationAttemptOutcome.Rejected,
            entry,
            null
        );

        // An unverified email proves nothing and is not reported.
        detection.Attempts.Attempts.Clear();
        await CompleteAsync(host, DecoyLogin, false);
        Assert.Empty(detection.Attempts.Attempts);
    }

    private static async Task<Answer> ReadAsync(HttpResponseMessage response)
    {
        using (response)
        {
            // The trace id is per request.
            return new(
                response.StatusCode,
                TraceIdPattern()
                    .Replace(
                        await response.Content.ReadAsStringAsync(),
                        "\"traceId\":\"-\""
                    )
            );
        }
    }

    private static async Task<string[]> AuditCodesAsync(PasswordFixture f)
    {
        await using PasswordContext context = f.Factory.CreateDbContext();
        return
        [
            .. (
                await context
                    .Set<AuthenticationAuditRecord>()
                    .Select(row => row.EventCode + "|" + row.ActorKey)
                    .ToListAsync()
            ).Order(StringComparer.Ordinal),
        ];
    }

    // The codes with the last Verified row read as the rejection a wrong
    // proof leaves; the verifier writes that row and the seam cannot change it.
    private static string[] AsRejected(string[] codes)
    {
        List<string> list = [.. codes];
        list.Remove("Authentication.Verified|");
        list.Add("Authentication.VerificationRejected|");
        return [.. list.Order(StringComparer.Ordinal)];
    }

    private static async Task<int> IntentsAsync(PrimitivesFixture intents)
    {
        await using PrimitivesContext context = intents.CreateDbContext();
        return await context.Set<OneTimeIntentRecord>().CountAsync();
    }

    private static AuthenticationAttempt Single(Detection detection) =>
        Assert.Single(detection.Attempts.Attempts);

    private static void AssertDecoy(
        AuthenticationAttempt attempt,
        AuthenticationAttemptMethod method,
        AuthenticationAttemptOutcome outcome,
        DecoyEntry entry,
        AuthenticationSubject? subject
    )
    {
        Assert.Equal(method, attempt.Method);
        Assert.Equal(outcome, attempt.Outcome);
        Assert.True(attempt.Decoy);
        Assert.Equal(entry.Id, attempt.DecoyEntryId);
        Assert.Equal(subject, attempt.Subject);
    }

    private static async Task<string> ContinuationAsync(LoginClient client) =>
        (await LoginHost.ValueAsync(await client.LoginAsync()))
            .GetProperty("continuation")
            .GetString()!;

    private static Task<LoginHost> StartEmailAsync(
        EmailLinkLoginTests.LinkMailer mailer,
        Detection detection
    ) =>
        LoginHost.StartAsync(
            identity: options =>
            {
                options.LoginMethods |= LoginMethods.EmailLink;
                options.EmailLink.MinimumDuration = TimeSpan.Zero;
            },
            services: services =>
            {
                services.AddSingleton<IEmailLinkLoginMailer>(mailer);
                detection.Register(services);
            }
        );

    private static async Task RequestLinkAsync(LoginClient client)
    {
        using HttpResponseMessage response = await client.PostAsync(
            client.Path("/email-link"),
            new { login = LoginHostDefaults.Login }
        );
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
    }

    private static Task<HttpResponseMessage> CompleteLinkAsync(
        LoginClient client,
        string token
    ) =>
        client.PostAsync(
            client.Path("/email-link/complete"),
            new { token, requestId = InteractiveSessionService.NewRequestId() }
        );

    private static string CookieName(string? setCookie) =>
        setCookie!.Split('=', 2)[0];

    private static Task<LoginHost> UnlinkedHostAsync(Detection detection) =>
        LoginHost.StartAsync(
            identity: options =>
                options.LoginMethods |= LoginMethods.ExternalProvider,
            services: services =>
            {
                detection.Register(services);
                services.AddSingleton<ILoginProviderLinks>(new Links(null));
            }
        );

    private static async Task<HttpContext> CompleteAsync(
        LoginHost host,
        string email,
        bool verified
    )
    {
        using IServiceScope scope = host.App.Services.CreateScope();
        var http = new DefaultHttpContext
        {
            RequestServices = scope.ServiceProvider,
        };
        http.Response.Body = new MemoryStream();
        string context = "foundation:" + new string('a', 64);
        DateTimeOffset now = host.F.Clock.GetUtcNow();
        var login = new ValidatedOidcLogin(
            new(
                "intent-1",
                "test-provider",
                new string('b', 64),
                new(context, OidcLoginPurpose.Login, "/done"),
                now,
                now.AddMinutes(5)
            ),
            new(
                "test-provider",
                "https://issuer.example.test",
                "external-subject",
                email,
                verified,
                now,
                now
            )
        );
        await TasselliOidcLogin.CompleteLoginAsync(http, login);
        return http;
    }

    private static async Task<LoginHost> PasskeyHostAsync(Detection detection)
    {
        LoginHost host = await LoginHost.StartAsync(services: services =>
        {
            detection.Register(services);
            services.Configure<StrongAuthenticationOptions>(options =>
                options.Methods |= StrongAuthenticationMethods.Passkey
            );
            services.AddNativePasskeys(options =>
            {
                options.RelyingPartyId = "example.test";
                options.Origins = ["https://example.test"];
            });
        });
        await host.SeedAsync();
        return host;
    }

    private static async Task EnrollAsync(
        LoginHost host,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        LoginClient caller = await host.ClientAsync(SessionProfile.Browser);
        caller.Remember(await LoginHost.ValueAsync(await caller.LoginAsync()));
        JsonElement registration = await LoginHost.ValueAsync(
            await caller.PostAsync(
                "/auth/identity/factors/passkeys/enrollment",
                new { }
            )
        );
        using var credential = JsonDocument.Parse(
            device.Register(registration.GetProperty("publicKey").GetRawText())
        );
        await LoginHost.ValueAsync(
            await caller.PostAsync(
                "/auth/identity/factors/passkeys/enrollment/complete",
                new
                {
                    challengeId = registration
                        .GetProperty("challengeId")
                        .GetString(),
                    credential = credential.RootElement.Clone(),
                    name = "Laptop",
                }
            )
        );
    }

    private static async Task<Answer> PasskeyLoginAsync(
        LoginHost host,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        JsonElement options = await LoginHost.ValueAsync(
            await client.PostAsync(
                "/auth/identity/passkey-login/browser/begin",
                new { }
            )
        );
        using var credential = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        return await ReadAsync(
            await client.PostAsync(
                "/auth/identity/passkey-login/browser/complete",
                new
                {
                    challengeId = options
                        .GetProperty("challengeId")
                        .GetString(),
                    credential = credential.RootElement.Clone(),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            )
        );
    }

    // Logs in with the password, then answers the passkey second factor with
    // a right assertion or, when valid is false, a wrong one.
    private static async Task<DateTimeOffset?> LastUseAsync(LoginHost host) =>
        (await host.F.AccountAsync()).Passkeys.Single().LastUsedAt;

    private static async Task<Answer> PasskeySecondFactorAsync(
        LoginHost host,
        PasskeyTests.SoftwareAuthenticator device,
        bool valid,
        Action? afterPassword = null
    )
    {
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        // A decoy is added after the password step, which now refuses it.
        afterPassword?.Invoke();
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        JsonElement options = await LoginHost.ValueAsync(
            await client.PostAsync(
                client.Path("/second-factor/passkey"),
                new { continuation }
            )
        );
        string assertion = device.Assert(
            options.GetProperty("publicKey").GetRawText()
        );
        if (!valid)
        {
            // Another challenge: the assertion does not verify.
            assertion = assertion.Replace(
                "\"type\":\"public-key\"",
                "\"type\":\"other\""
            );
        }
        using var credential = JsonDocument.Parse(assertion);
        return await ReadAsync(
            await client.PostAsync(
                client.Path("/second-factor/passkey/complete"),
                new
                {
                    continuation,
                    challengeId = options
                        .GetProperty("challengeId")
                        .GetString(),
                    credential = credential.RootElement.Clone(),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            )
        );
    }

    [System.Text.RegularExpressions.GeneratedRegex("\"traceId\":\"[0-9a-f]+\"")]
    private static partial System.Text.RegularExpressions.Regex TraceIdPattern();

    // Hosts register this through their services hook; the gate reads the
    // catalog by reference, so a decoy can be added after the host started.
    private sealed class Detection
    {
        public FakeDecoyCatalog Catalog { get; } = new();
        public RecordingAttemptObserver Attempts { get; } = new();

        public void Register(IServiceCollection services)
        {
            services.AddSingleton<IDecoyCatalog>(Catalog);
            services.AddSingleton<IAuthenticationAttemptObserver>(Attempts);
        }
    }

    private sealed record Answer(HttpStatusCode Status, string Body);

    private sealed class EventSink : ISecurityEventObserver
    {
        public ConcurrentQueue<SecurityEvent> Events { get; } = new();

        public Task OnEventAsync(
            SecurityEvent securityEvent,
            CancellationToken cancellationToken
        )
        {
            Events.Enqueue(securityEvent);
            return Task.CompletedTask;
        }
    }

    private sealed class Credentials
        : TimeProvider,
            ICredentialAuthority,
            ICredentialStore
    {
        private readonly ConcurrentDictionary<
            string,
            CredentialRecord
        > _records = new(StringComparer.Ordinal);

        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public IPAddress Ip { get; } = IPAddress.Parse("192.0.2.17");

        public CredentialService Service(Detection? detection = null) =>
            detection is null
                ? new(
                    this,
                    this,
                    this,
                    Microsoft.Extensions.Options.Options.Create(
                        new CredentialOptions()
                    )
                )
                : new(
                    this,
                    this,
                    this,
                    Microsoft.Extensions.Options.Options.Create(
                        new CredentialOptions()
                    ),
                    detection.Catalog,
                    [detection.Attempts]
                );

        public Task<IssuedCredential> IssueAsync(
            CredentialService service,
            CredentialKind kind
        ) =>
            service.IssueAsync(
                new("test", "admin", Guid.NewGuid()),
                new(
                    kind,
                    new(CredentialOwnerKind.User, "test", "owner"),
                    "integration",
                    "api",
                    ["read"],
                    Now.AddDays(1),
                    new(CredentialNetworkMode.AllowList, ["192.0.2.0/24"])
                )
            );

        public override DateTimeOffset GetUtcNow() => Now;

        public Task<CredentialAdmission?> AuthorizeCreationAsync(
            CredentialActor actor,
            CredentialIssueRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(new(1, ["read"]));

        public Task<CredentialAdmission?> ResolveAsync(
            CredentialOwner owner,
            string audience,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(new(1, ["read"]));

        public Task<bool> TryCreateAsync(
            CredentialActor actor,
            CredentialRecord record,
            int maximumActive,
            CancellationToken cancellationToken
        ) => Task.FromResult(_records.TryAdd(record.Id, record));

        public Task<CredentialRecord?> FindAsync(
            string id,
            CancellationToken cancellationToken
        ) => Task.FromResult(_records.GetValueOrDefault(id));

        public Task<bool> TryAddAccessAsync(
            MachineAccessRecord access,
            long ownerVersion,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<MachineAccessRecord?> FindAccessAsync(
            string hash,
            CancellationToken cancellationToken
        ) => Task.FromResult<MachineAccessRecord?>(null);

        public Task<bool> RevokeAsync(
            CredentialActor actor,
            string id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);
    }

    private sealed class Links(AccountResolution? resolution)
        : ILoginProviderLinks
    {
        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult<ImmutableArray<string>>(["test-provider"]);

        public Task<AccountResolution?> ResolveAsync(
            OidcExternalIdentity identity,
            CancellationToken cancellationToken
        ) => Task.FromResult(resolution);
    }
}
