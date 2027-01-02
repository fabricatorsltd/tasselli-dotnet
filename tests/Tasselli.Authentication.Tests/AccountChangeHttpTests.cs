using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0010 over HTTP: in FreshFactor mode only an account change proof, made
// for the purpose moments before and spent by one change, authorizes a
// password change or a factor change.
public sealed partial class SessionHttpTests
{
    private const string AccountChangePurpose = "accountChange";

    private const string RecoveryCode = "0123456789ABCDEF0123456789ABCDEF";

    private static readonly AsyncLocal<ConcurrentQueue<(
        string,
        string
    )>?> CountedHere = new();

    [Theory]
    [InlineData(AccountChangeMode.Session)]
    [InlineData(AccountChangeMode.FreshFactor)]
    public async Task AFreshPasskeySessionChangesTheAccountOnlyInSessionMode(
        AccountChangeMode mode
    )
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        // A fresh PhishingResistant login, as a relayed one would be.
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        string secret = await EnrollTotpAsync(caller, host);
        policies.AccountChange = new(
            mode,
            AccountChangeRemovalLevel.MatchRemoved
        );
        bool fresh = mode == AccountChangeMode.FreshFactor;

        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.Equal(fresh, state.TryGetProperty("accountChange", out _));
        if (fresh)
        {
            JsonElement change = state.GetProperty("accountChange");
            Assert.Equal("freshFactor", change.GetProperty("mode").GetString());
            Assert.Equal(
                "matchRemoved",
                change.GetProperty("removalLevel").GetString()
            );
            Assert.Equal(
                300,
                change.GetProperty("maximumAgeSeconds").GetInt32()
            );
        }

        // Without a proof: the session alone in Session mode, a refusal that
        // names the level and the methods in FreshFactor mode.
        (string Path, object? Body)[] changes =
        [
            (Identity + "/factors/recovery-codes", new { }),
            (Identity + "/factors/passkeys/enrollment", new { }),
            (
                Identity + "/password",
                new
                {
                    currentPassword = StoredPassword,
                    newPassword = "a fresh horse battery",
                }
            ),
        ];
        foreach ((string path, object? body) in changes)
        {
            using HttpResponseMessage response = await caller.SendAsync(
                path,
                body
            );
            if (!fresh)
            {
                Assert.True(response.IsSuccessStatusCode, path);
                continue;
            }
            JsonElement error = await ErrorBodyAsync(
                response,
                HttpStatusCode.Unauthorized
            );
            Assert.Equal(
                "Authentication.AccountChangeProofRequired",
                error.GetProperty("code").GetString()
            );
            Assert.Equal("multiFactor", error.GetProperty("level").GetString());
            Assert.Equal(
                ["totp", "passkey"],
                Strings(error.GetProperty("methods"))
            );
        }

        // A proof without the purpose: lifts the session in Session mode;
        // refused unspent in FreshFactor mode.
        host.State.Base.Clock.Advance();
        string plain = await TotpStepUpAsync(caller, host, secret);
        using (
            HttpResponseMessage response = await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, plain)
            )
        )
        {
            if (fresh)
            {
                Assert.Equal(
                    "Authentication.InvalidProof",
                    (await ErrorBodyAsync(response, HttpStatusCode.BadRequest))
                        .GetProperty("code")
                        .GetString()
                );
                // Still unspent: an accept-only endpoint redeems it, as a
                // proof below the PhishingResistant session that lifts
                // nothing, instead of answering 400.
                Assert.Equal(
                    "false",
                    await TextAsync(
                        await caller.SendAsync(
                            "/account-change-test/accept",
                            new { },
                            (StepUpHeader, plain)
                        )
                    )
                );
            }
            else
            {
                Assert.True(response.IsSuccessStatusCode);
            }
        }

        // The accountChange purpose: unknown in Session mode, as the member
        // was before, and nothing is minted; one change in FreshFactor.
        host.State.Base.Clock.Advance();
        string proof = "";
        if (fresh)
        {
            proof = await ChangeProofAsync(caller, host, secret);
            Assert.Equal(
                10,
                (
                    await ValueAsync(
                        await caller.SendAsync(
                            Identity + "/factors/recovery-codes",
                            new { },
                            (StepUpHeader, proof)
                        )
                    )
                )
                    .GetProperty("codes")
                    .GetArrayLength()
            );
        }
        else
        {
            (string Path, object Body)[] purposes =
            [
                (
                    Identity + "/step-up/totp",
                    new { purpose = AccountChangePurpose }
                ),
                (
                    Identity + "/step-up/passkey",
                    new { purpose = AccountChangePurpose }
                ),
                (
                    Identity + "/reauthentication/password",
                    new
                    {
                        password = StoredPassword,
                        purpose = AccountChangePurpose,
                    }
                ),
            ];
            int completions = (await AccountAsync(host)).Completions.Length;
            foreach ((string path, object body) in purposes)
            {
                Assert.Equal(
                    "Authentication.InvalidInput",
                    await EnvelopeAsync(
                        await caller.SendAsync(path, body),
                        HttpStatusCode.BadRequest
                    )
                );
            }
            Assert.Equal(
                completions,
                (await AccountAsync(host)).Completions.Length
            );
        }

        // The removal of the TOTP, with the session alone or with a proof.
        string totpId = await FactorIdAsync(caller, "totp");
        if (fresh)
        {
            host.State.Base.Clock.Advance();
            proof = await ChangeProofAsync(caller, host, secret);
        }
        using HttpResponseMessage removed = fresh
            ? await caller.DeleteAsync(
                Identity + "/factors/" + totpId,
                (StepUpHeader, proof)
            )
            : await caller.DeleteAsync(Identity + "/factors/" + totpId);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
    }

    [Fact]
    public async Task AnAccountChangeProofCoversOneChangeAndNothingElse()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(
            host,
            policies,
            identity: options =>
            {
                options.ElevationLifetime = TimeSpan.FromMinutes(5);
                options.AccountChange.MaximumAge = TimeSpan.FromMinutes(1);
            },
            more: services =>
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.CompletionLifetime = TimeSpan.FromMinutes(5)
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );

        // Refused unspent by a host endpoint and by /elevate.
        host.State.Base.Clock.Advance();
        string proof = await ChangeProofAsync(caller, host, secret);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/account-change-test/accept",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/" + caller.Path + "/elevate",
                new { proof }
            )
        )
        {
            Assert.Equal(HttpStatusCode.BadRequest, elevated.StatusCode);
        }
        // One change, then spent.
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, proof)
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );

        // Too old: past MaximumAge, still unexpired, spent and refused. A
        // proof too weak for its change is spent the same way (see the
        // removal of a passkey with a TOTP proof).
        host.State.Base.Clock.Advance();
        string old = await ChangeProofAsync(caller, host, secret);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        await AssertChangeRefusedThenSpentAsync(caller, old, "multiFactor");

        // Another session's proof is not this session's.
        host.State.Base.Clock.Advance();
        string foreign = await ChangeProofAsync(other, host, secret);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { },
                    (StepUpHeader, foreign)
                ),
                HttpStatusCode.BadRequest
            )
        );

        // A proof minted before another account change is gone with it.
        host.State.Base.Clock.Advance();
        string before = await ChangeProofAsync(caller, host, secret);
        host.State.Base.Clock.Advance();
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, await ChangeProofAsync(caller, host, secret))
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { },
                    (StepUpHeader, before)
                ),
                HttpStatusCode.BadRequest
            )
        );

        // An elevation window never counts.
        host.State.Base.Clock.Advance();
        await caller.RefreshAsync();
        using (
            HttpResponseMessage elevated = await caller.SendAsync(
                "/auth/session/" + caller.Path + "/elevate",
                new { proof = await TotpStepUpAsync(caller, host, secret) }
            )
        )
        {
            elevated.EnsureSuccessStatusCode();
        }
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task AnEnrollmentCarriesItsProofToOneCompletionWithinTheMaximumAge()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies, identity: options =>
            options.AccountChange.MaximumAge = TimeSpan.FromMinutes(1)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );

        // Past MaximumAge the recorded proof no longer counts.
        host.State.Base.Clock.Advance();
        JsonElement late = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment",
                new { },
                (StepUpHeader, await ChangeProofAsync(caller, host, secret))
            )
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            await EnvelopeAsync(
                await CompleteChangeEnrollmentAsync(caller, device, late),
                HttpStatusCode.Unauthorized
            )
        );

        // Within it, the completion needs no second proof, and the proof
        // goes with the challenge it completed.
        host.State.Base.Clock.Advance();
        JsonElement begun = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment",
                new { },
                (StepUpHeader, await ChangeProofAsync(caller, host, secret))
            )
        );
        await ValueAsync(
            await CompleteChangeEnrollmentAsync(caller, device, begun)
        );
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            await EnvelopeAsync(
                await CompleteChangeEnrollmentAsync(caller, device, begun),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task ATotpProofCannotRemoveAPasskeyUnlessTheRemovalLevelIsMultiFactor()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            device,
            await TotpStepUpAsync(caller, host, secret)
        );
        string passkeyId = await FactorIdAsync(caller, "passkey");
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );

        // The downgrade: a TOTP proof is spent and the removal asks a
        // passkey.
        host.State.Base.Clock.Advance();
        string totp = await ChangeProofAsync(caller, host, secret);
        JsonElement refused = await ErrorBodyAsync(
            await caller.DeleteAsync(
                Identity + "/factors/" + passkeyId,
                (StepUpHeader, totp)
            ),
            HttpStatusCode.Unauthorized
        );
        Assert.Equal(
            "phishingResistant",
            refused.GetProperty("level").GetString()
        );
        Assert.Equal(["passkey"], Strings(refused.GetProperty("methods")));
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.DeleteAsync(
                    Identity + "/factors/" + passkeyId,
                    (StepUpHeader, totp)
                ),
                HttpStatusCode.BadRequest
            )
        );

        // MultiFactor removals take the TOTP proof.
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MultiFactor
        );
        host.State.Base.Clock.Advance();
        using HttpResponseMessage removed = await caller.DeleteAsync(
            Identity + "/factors/" + passkeyId,
            (StepUpHeader, await ChangeProofAsync(caller, host, secret))
        );
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
    }

    [Fact]
    public async Task APasskeyProofRemovesAPasskeyAndOneFromOutsideItsCooldownEnrollsAPeer()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var victim = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        using var spare = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        using var added = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollPasskeyAsync(caller, victim);
        caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            victim
        );
        await EnrollPasskeyAsync(caller, spare);
        // Both written in Session mode: outside any cooldown, as credentials
        // written before the mode was on.
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );

        // A passkey proof from outside its cooldown enrolls a passkey that
        // can remove another one at once.
        await EnrollPasskeyAsync(
            caller,
            added,
            await PasskeyChangeProofAsync(caller, victim)
        );
        AuthenticationAccount account = await AccountAsync(host);
        PasskeyCredential enrolled = account.Passkeys[^1];
        Assert.Equal(
            AuthenticationAssurance.PhishingResistant,
            enrolled.EnrollmentAssurance
        );
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow(),
            enrolled.CooldownStartsAt
        );
        Caller newcomer = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            added
        );
        using HttpResponseMessage removed = await newcomer.DeleteAsync(
            Identity + "/factors/" + account.Passkeys[1].Id,
            (StepUpHeader, await PasskeyChangeProofAsync(newcomer, added))
        );
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
    }

    [Fact]
    public async Task ALostPhoneIsReplacedAtOnceAndItsPasskeyRemovedAfterTheCooldown()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var lost = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        using var replacement = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            lost,
            await TotpStepUpAsync(caller, host, secret)
        );
        string lostId = await FactorIdAsync(caller, "passkey");
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        )
        {
            RecentFactorCooldown = TimeSpan.FromHours(1),
        };

        // A TOTP proof, as a relayed one would be, enrolls a passkey that
        // signs in at once.
        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            replacement,
            await ChangeProofAsync(caller, host, secret)
        );
        DateTimeOffset enrolledAt = host.State.Base.Clock.GetUtcNow();
        Caller phone = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            replacement
        );

        // Signed in and stepped up with, its proof still waits for the
        // cooldown to remove the older passkey.
        JsonElement waiting = await ErrorBodyAsync(
            await phone.DeleteAsync(
                Identity + "/factors/" + lostId,
                (
                    StepUpHeader,
                    await PasskeyChangeProofAsync(phone, replacement)
                )
            ),
            HttpStatusCode.Conflict
        );
        Assert.Equal(
            "Authentication.RecentFactorCooldown",
            waiting.GetProperty("code").GetString()
        );
        Assert.Equal(
            enrolledAt + TimeSpan.FromHours(1),
            waiting.GetProperty("availableAt").GetDateTimeOffset()
        );

        host.State.Base.Clock.Advance(TimeSpan.FromHours(1));
        await phone.RefreshAsync();
        using HttpResponseMessage removed = await phone.DeleteAsync(
            Identity + "/factors/" + lostId,
            (StepUpHeader, await PasskeyChangeProofAsync(phone, replacement))
        );
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
    }

    [Fact]
    public async Task AChainOfEnrollmentsKeepsTheFirstLinksLevelAndStart()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var victim = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        using var first = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        using var second = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            victim,
            await TotpStepUpAsync(caller, host, secret)
        );
        string victimId = await FactorIdAsync(caller, "passkey");
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        )
        {
            RecentFactorCooldown = TimeSpan.FromHours(1),
        };

        // TOTP enrolls A; A's PhishingResistant proof enrolls B.
        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            first,
            await ChangeProofAsync(caller, host, secret)
        );
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(10));
        Caller relay = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            first
        );
        await EnrollPasskeyAsync(
            relay,
            second,
            await PasskeyChangeProofAsync(relay, first)
        );
        AuthenticationAccount account = await AccountAsync(host);
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            account.Passkeys[^1].EnrollmentAssurance
        );
        Assert.Equal(started, account.Passkeys[^1].CooldownStartsAt);
        Assert.Equal(started, account.Passkeys[^2].CooldownStartsAt);

        // B cannot remove the victim's passkey before A's window ends.
        Caller last = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            second
        );
        JsonElement waiting = await ErrorBodyAsync(
            await last.DeleteAsync(
                Identity + "/factors/" + victimId,
                (StepUpHeader, await PasskeyChangeProofAsync(last, second))
            ),
            HttpStatusCode.Conflict
        );
        Assert.Equal(
            started + TimeSpan.FromHours(1),
            waiting.GetProperty("availableAt").GetDateTimeOffset()
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(51));
        await last.RefreshAsync();
        using HttpResponseMessage removed = await last.DeleteAsync(
            Identity + "/factors/" + victimId,
            (StepUpHeader, await PasskeyChangeProofAsync(last, second))
        );
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
    }

    [Fact]
    public async Task AZeroCooldownFromThePolicyProviderTurnsTheCheckOff()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var victim = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        using var added = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            victim,
            await TotpStepUpAsync(caller, host, secret)
        );
        string victimId = await FactorIdAsync(caller, "passkey");
        // The host keeps 24 hours; this subject's policy says Zero.
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        )
        {
            RecentFactorCooldown = TimeSpan.Zero,
        };
        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            added,
            await ChangeProofAsync(caller, host, secret)
        );
        Caller newcomer = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            added
        );
        using HttpResponseMessage removed = await newcomer.DeleteAsync(
            Identity + "/factors/" + victimId,
            (StepUpHeader, await PasskeyChangeProofAsync(newcomer, added))
        );
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
    }

    [Fact]
    public async Task APasswordChangeRequiredSessionStepsUpOnlyForAnAccountChange()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        IdentityFactsSource facts = Admitted(host);
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.PasswordChangeRequired,
                TimeSpan.FromHours(1)
            ),
        };
        await StartAccountChangeAsync(host, policies, facts);
        // The restricted session repairs: it enrolls a first factor, and its
        // password change then asks for a MultiFactor proof.
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);

        // Session mode: the step-up routes stay closed to it, as before.
        string restricted = await RestrictedShapeAsync(caller);
        Assert.Equal(
            restricted,
            await ShapeAsync(
                await caller.SendAsync(
                    Identity + "/step-up/totp",
                    new { purpose = AccountChangePurpose }
                )
            )
        );

        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );
        Assert.Equal(
            restricted,
            await ShapeAsync(
                await caller.SendAsync(Identity + "/step-up/totp", new { })
            )
        );
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/password",
                    new
                    {
                        currentPassword = StoredPassword,
                        newPassword = "a fresh horse battery",
                    }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        host.State.Base.Clock.Advance();
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/password",
                new
                {
                    currentPassword = StoredPassword,
                    newPassword = "a fresh horse battery",
                },
                (StepUpHeader, await ChangeProofAsync(caller, host, secret))
            )
        );
    }

    [Fact]
    public async Task ASubjectWithoutAFactorKeepsTheBootstrapAndPasswordRules()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies
        {
            AccountChange = new(
                AccountChangeMode.FreshFactor,
                AccountChangeRemovalLevel.MatchRemoved
            ),
        };
        await StartAccountChangeAsync(host, policies);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // The current password is the Primary change level.
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/password",
                new
                {
                    currentPassword = StoredPassword,
                    newPassword = "a fresh horse battery",
                }
            )
        );
        // A first factor enrolls on the fresh Primary session.
        string secret = await EnrollTotpAsync(caller, host);
        AuthenticationAccount account = await AccountAsync(host);
        Assert.Equal(
            AuthenticationAssurance.Primary,
            account.Totp!.EnrollmentAssurance
        );
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow(),
            account.Totp.CooldownStartsAt
        );

        // New codes record the proof that issued them.
        host.State.Base.Clock.Advance();
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, await ChangeProofAsync(caller, host, secret))
            )
        );
        Assert.NotNull((await AccountAsync(host)).RecoveryIssuedAt);

        // Its own proof removes it although it is within its cooldown: the
        // cooldown is about another factor. The codes go with the last
        // factor, and their provenance with them.
        host.State.Base.Clock.Advance();
        string totpId = await FactorIdAsync(caller, "totp");
        using HttpResponseMessage removed = await caller.DeleteAsync(
            Identity + "/factors/" + totpId,
            (StepUpHeader, await ChangeProofAsync(caller, host, secret))
        );
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        account = await AccountAsync(host);
        Assert.Empty(account.RecoveryHashes);
        Assert.Null(account.RecoveryIssuedAt);
        Assert.Null(account.RecoveryIssueAssurance);
        Assert.Null(account.RecoveryCooldownStartsAt);
    }

    [Fact]
    public async Task AStaleBootstrapSessionEnrollsWithAPrimaryAccountChangeProof()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies
        {
            AccountChange = new(
                AccountChangeMode.FreshFactor,
                AccountChangeRemovalLevel.MatchRemoved
            ),
        };
        await StartAccountChangeAsync(host, policies);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/totp/enrollment",
                    new { name = "Phone" }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        string primary = await ProofOfAsync(
            await caller.SendAsync(
                Identity + "/reauthentication/password",
                new
                {
                    password = StoredPassword,
                    purpose = AccountChangePurpose,
                }
            )
        );
        await EnrollTotpWithProofAsync(caller, host, primary);
    }

    [Fact]
    public async Task AHostResolvedServiceAppliesFreshFactorMode()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        Assert.Equal(
            "regenerated",
            await TextAsync(
                await caller.SendAsync(
                    "/account-change-test/regenerate",
                    new { }
                )
            )
        );
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            await TextAsync(
                await caller.SendAsync(
                    "/account-change-test/regenerate",
                    new { }
                )
            )
        );
    }

    [Fact]
    public async Task TheAccountChangeStateHoldsTheProofAgeToStepUpMaximumAge()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies
        {
            AccountChange = new(
                AccountChangeMode.FreshFactor,
                AccountChangeRemovalLevel.MultiFactor
            ),
        };
        await StartAccountChangeAsync(host, policies, identity: options =>
            options.StepUpMaximumAge = TimeSpan.FromMinutes(2)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Browser);
        JsonElement change = (
            await ValueAsync(await caller.SendAsync(Identity + "/state"))
        ).GetProperty("accountChange");
        Assert.Equal(
            "multiFactor",
            change.GetProperty("removalLevel").GetString()
        );
        Assert.Equal(120, change.GetProperty("maximumAgeSeconds").GetInt32());
    }

    [Fact]
    public async Task TheRefusalSignalWaitsForSignalAfterAndEveryCheckIsCountedAndAudited()
    {
        await using var host = new HttpFixture { PreserveContext = true };
        var signals = new RecordingSignals();
        DateTimeOffset after = host.State.Base.Clock.GetUtcNow().AddHours(1);
        await StartAccountChangeAsync(
            host,
            new AccountChangePolicies(),
            identity: options =>
            {
                options.AccountChange.Mode = AccountChangeMode.FreshFactor;
                options.AccountChange.SignalAfter = after;
            },
            more: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        var counted = new ConcurrentQueue<(string, string)>();
        using MeterListener listener = ListenChecks(counted);

        // Before SignalAfter: refused and counted, no signal.
        await AssertProofRequiredAsync(caller);
        Assert.Empty(signals.Written);

        // After it: one signal per subject and hour.
        host.State.Base.Clock.Advance(TimeSpan.FromHours(1));
        await caller.RefreshAsync();
        await AssertProofRequiredAsync(caller);
        await AssertProofRequiredAsync(caller);
        SecuritySignal signal = Assert.Single(signals.Written);
        Assert.Equal(SecurityRules.AccountChangeRefused, signal.Rule);
        Assert.Equal(SecuritySeverity.Low, signal.Severity);

        // A proof passes, and the redemption row names its method.
        host.State.Base.Clock.Advance();
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/password",
                new
                {
                    currentPassword = StoredPassword,
                    newPassword = "a fresh horse battery",
                },
                (StepUpHeader, await ChangeProofAsync(caller, host, secret))
            )
        );
        Assert.Equal(
            [
                ("recovery_codes", "proof_required"),
                ("recovery_codes", "proof_required"),
                ("recovery_codes", "proof_required"),
                ("password", "allowed"),
            ],
            counted
        );
        await using StrongAuthenticationTests.AuthenticationContext read =
            host.State.Base.Factory.CreateDbContext();
        string[] codes = await read.Set<AuthenticationAuditRecord>()
            .Where(row =>
                row.EventCode.StartsWith("Authentication.AccountChangeProof")
            )
            .Select(row => row.EventCode)
            .ToArrayAsync();
        Assert.Equal(["Authentication.AccountChangeProofTotp"], codes);
    }

    [Fact]
    public async Task WithoutSignalAfterARefusalRaisesNoSignal()
    {
        await using var host = new HttpFixture();
        var signals = new RecordingSignals();
        await StartAccountChangeAsync(
            host,
            new AccountChangePolicies(),
            identity: options =>
                options.AccountChange.Mode = AccountChangeMode.FreshFactor,
            more: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance(TimeSpan.FromDays(1));
        await caller.RefreshAsync();
        await AssertProofRequiredAsync(caller);
        Assert.Empty(signals.Written);
    }

    [Fact]
    public async Task ARecoverySessionWithOldCodesReplacesAtOnceAndItsReplacementWaits()
    {
        await using LoginHost host = await StartRecoveryAsync(
            AccountChangeRemovalLevel.MultiFactor
        );
        await host.SeedAsync();
        await SeedRecoveryAsync(host, "lost-key", "other-key");
        LoginClient recovery = await RecoveryLoginAsync(host, RecoveryCode);

        // Codes written before the mode was on count as old: the Recovery
        // session enrolls a replacement and removes the lost factor at once.
        host.F.Clock.Advance(TimeSpan.FromMinutes(1));
        string secret = await RecoveryTotpAsync(host, recovery);
        using (
            HttpResponseMessage removed = await recovery.DeleteAsync(
                Identity + "/factors/lost-key"
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.Equal(
            AuthenticationAssurance.Recovery,
            account.Totp!.EnrollmentAssurance
        );
        DateTimeOffset replaced = account.Totp.CooldownStartsAt!.Value;

        // A proof from the replacement waits for its cooldown.
        host.F.Clock.Advance();
        LoginClient phone = await TotpLoginAsync(host, secret);
        JsonElement waiting = await LoginHost.ErrorAsync(
            await RemoveWithProofAsync(host, phone, secret, "other-key"),
            HttpStatusCode.Conflict
        );
        Assert.Equal(
            "Authentication.RecentFactorCooldown",
            waiting.GetProperty("code").GetString()
        );
        Assert.Equal(
            replaced + TimeSpan.FromHours(1),
            waiting.GetProperty("availableAt").GetDateTimeOffset()
        );
        host.F.Clock.Advance(TimeSpan.FromHours(1));
        await phone.RefreshedAsync();
        using HttpResponseMessage after = await RemoveWithProofAsync(
            host,
            phone,
            secret,
            "other-key"
        );
        Assert.Equal(HttpStatusCode.NoContent, after.StatusCode);
    }

    [Fact]
    public async Task CodesRegeneratedByARelayedProofHoldTheirRecoverySessionToTheCooldown()
    {
        await using LoginHost host = await StartRecoveryAsync(
            AccountChangeRemovalLevel.MatchRemoved
        );
        string seeded = await host.SeedFactorsAsync();
        await SeedRecoveryAsync(host, "victim-key");

        // A relayed TOTP proof regenerates the recovery codes.
        host.F.Clock.Advance();
        LoginClient relay = await TotpLoginAsync(host, seeded);
        host.F.Clock.Advance();
        relay.Headers[StepUpHeader] = await LoginChangeProofAsync(
            host,
            relay,
            seeded
        );
        string[] codes =
        [
            .. (
                await LoginHost.ValueAsync(
                    await relay.PostAsync(
                        Identity + "/factors/recovery-codes",
                        new { }
                    )
                )
            )
                .GetProperty("codes")
                .EnumerateArray()
                .Select(code => code.GetString()!),
        ];
        relay.Headers.Remove(StepUpHeader);
        DateTimeOffset issued = host.F.Clock.GetUtcNow();
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            account.RecoveryIssueAssurance
        );
        Assert.Equal(issued, account.RecoveryCooldownStartsAt);

        // The Recovery session of a new code enrolls a replacement at once,
        // and cannot remove the victim's passkey within the window.
        LoginClient recovery = await RecoveryLoginAsync(host, codes[0]);
        host.F.Clock.Advance(TimeSpan.FromMinutes(1));
        await RecoveryTotpAsync(host, recovery);
        JsonElement waiting = await LoginHost.ErrorAsync(
            await recovery.DeleteAsync(Identity + "/factors/victim-key"),
            HttpStatusCode.Conflict
        );
        Assert.Equal(
            issued + TimeSpan.FromHours(1),
            waiting.GetProperty("availableAt").GetDateTimeOffset()
        );

        // After it, a new Recovery session replaces and removes.
        host.F.Clock.Advance(TimeSpan.FromHours(1));
        LoginClient later = await RecoveryLoginAsync(host, codes[1]);
        host.F.Clock.Advance(TimeSpan.FromMinutes(1));
        await RecoveryTotpAsync(host, later);
        using HttpResponseMessage removed = await later.DeleteAsync(
            Identity + "/factors/victim-key"
        );
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
    }

    [Fact]
    public async Task ARecoverySessionFromCodesTheVictimReplacedRemovesNothing()
    {
        await using LoginHost host = await StartRecoveryAsync(
            AccountChangeRemovalLevel.MatchRemoved
        );
        string seeded = await host.SeedFactorsAsync();
        await SeedRecoveryAsync(host, "victim-key");

        // A relayed TOTP proof regenerates the codes, and one of them opens
        // a Recovery session.
        host.F.Clock.Advance();
        string[] relayed = await RegenerateWithTotpAsync(
            host,
            await TotpLoginAsync(host, seeded),
            seeded
        );
        LoginClient recovery = await RecoveryLoginAsync(host, relayed[0]);

        // The victim regenerates them with a passkey proof: the new set is
        // PhishingResistant, which LoginHost stands for by rewriting the
        // level a TOTP proof recorded.
        host.F.Clock.Advance(TimeSpan.FromMinutes(1));
        await RegenerateWithTotpAsync(
            host,
            await TotpLoginAsync(host, seeded),
            seeded
        );
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.True(
            await host.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        RecoveryIssueAssurance =
                            AuthenticationAssurance.PhishingResistant,
                    },
                    account.Version,
                    null,
                    host.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );

        // The Recovery session of the old set still enrolls a replacement,
        // but the new set's level is not its own: it removes nothing.
        host.F.Clock.Advance(TimeSpan.FromMinutes(1));
        await RecoveryTotpAsync(host, recovery);
        Assert.Equal(
            "Authentication.SessionRestricted",
            (
                await LoginHost.ErrorAsync(
                    await recovery.DeleteAsync(
                        Identity + "/factors/victim-key"
                    ),
                    HttpStatusCode.Forbidden
                )
            )
                .GetProperty("code")
                .GetString()
        );
        Assert.Contains((await host.F.AccountAsync()).Passkeys, key =>
            key.Id == "victim-key"
        );
    }

    [Fact]
    public async Task APasswordChangeRequiredSessionIsRefusedAsBeforeWhenItsRuleCannotBeRead()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        IdentityFactsSource facts = Admitted(host);
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.PasswordChangeRequired,
                TimeSpan.FromHours(1)
            ),
        };
        // A host principal source that reads no MFA policy, so the session
        // scheme's rule read is the first one to reach the provider.
        var last = new PrincipalMemo();
        await StartAccountChangeAsync(host, policies, facts, after: services =>
        {
            services.RemoveAll<ISessionPrincipalSource>();
            services.AddScoped<ISessionPrincipalSource>(
                provider => new HostPrincipals(
                    ActivatorUtilities.CreateInstance<TasselliSessionPrincipalSource>(
                        provider
                    ),
                    policies,
                    last
                )
            );
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string restricted = await RestrictedShapeAsync(caller);

        // A failing policy provider neither signs the session out nor
        // answers 500: the step-up route refuses the kind as before.
        foreach (
            Exception failure in new Exception[]
            {
                new StrongAuthenticationException(
                    "Authentication.PolicyUnavailable"
                ),
                new InvalidOperationException("policy store down"),
            }
        )
        {
            policies.Failure = failure;
            Assert.Equal(
                restricted,
                await ShapeAsync(
                    await caller.SendAsync(
                        Identity + "/step-up/totp",
                        new { purpose = AccountChangePurpose }
                    )
                )
            );
        }
    }

    [Fact]
    public async Task APasswordChangeRequiredSessionOnStepUpIsRefusedAsBeforeAndBeforeAnyAccessCheck()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        IdentityFactsSource facts = Admitted(host);
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.PasswordChangeRequired,
                TimeSpan.FromHours(1)
            ),
        };
        // Host middleware after authorization: it sees a request only once
        // the session scheme let it through.
        var reached = new HashSet<string>(StringComparer.Ordinal);
        await StartAccountChangeAsync(
            host,
            policies,
            facts,
            more: ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.Deny, AccessPoint.StepUp)
            ),
            map: app =>
                app.Use(
                    async (context, next) =>
                    {
                        if (context.Request.Path.Value!.Contains("/step-up/"))
                        {
                            reached.Add(context.Request.Path.Value);
                        }
                        await next(context);
                    }
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        peer.Address = ZoneOutside;

        // The reference: an identity route that does not admit the kind.
        string restricted = await RestrictedShapeAsync(caller);
        // Session mode with the purpose, FreshFactor mode without it, and
        // completions of challenges that are not account change ones.
        object begin = new { purpose = AccountChangePurpose };
        (string Path, object Session, object Fresh)[] requests =
        [
            (Identity + "/step-up/totp", begin, new { }),
            (
                Identity + "/step-up/totp/complete",
                new { challengeId = "none", code = "000000" },
                new { challengeId = "none", code = "000000" }
            ),
            (Identity + "/step-up/passkey", begin, new { }),
            (
                Identity + "/step-up/passkey/complete",
                new { challengeId = "none", credential = new { } },
                new { challengeId = "none", credential = new { } }
            ),
        ];
        foreach (AccountChangeMode mode in Enum.GetValues<AccountChangeMode>())
        {
            policies.AccountChange = new(
                mode,
                AccountChangeRemovalLevel.MatchRemoved
            );
            foreach ((string path, object session, object fresh) in requests)
            {
                object sent =
                    mode == AccountChangeMode.FreshFactor ? fresh : session;
                Assert.Equal(
                    restricted,
                    await ShapeAsync(await caller.SendAsync(path, sent))
                );
                Assert.Equal(
                    mode == AccountChangeMode.FreshFactor,
                    reached.Remove(path)
                );
            }
        }

        // No access check ran: the Deny rule wrote no row.
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task AServiceUnderTheHostsOwnAuthorityAppliesFreshFactorMode()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies, after: services =>
        {
            services.RemoveAll<IStrongAuthenticationAuthority>();
            services.AddScoped<IStrongAuthenticationAuthority>(
                provider => new HostAuthority(
                    new TasselliHttpAuthenticationAuthority(
                        provider.GetRequiredService<IHttpContextAccessor>(),
                        provider.GetRequiredService<TasselliAuthenticationPolicy>()
                    )
                )
            );
        });
        Assert.Null(
            host.App.Services.GetService<IDeviceKeyAttestationRunner>()
        );
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        Caller caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        Assert.Equal(
            "regenerated",
            await TextAsync(
                await caller.SendAsync(
                    "/account-change-test/regenerate",
                    new { }
                )
            )
        );
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            await TextAsync(
                await caller.SendAsync(
                    "/account-change-test/regenerate",
                    new { }
                )
            )
        );
    }

    [Fact]
    public async Task AProofRequiredListsAPasskeyOnlyWhenOneIsUserVerified()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        // A passkey without user verification, written past the service.
        AuthenticationAccount account = await AccountAsync(host);
        Assert.True(
            await host.State.Base.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Passkeys = account.Passkeys.Add(
                            new PasskeyCredential(
                                "bm8tdXY",
                                "Old key",
                                "AAAA",
                                host.State.Base.Clock.GetUtcNow(),
                                0,
                                [],
                                false,
                                false,
                                false,
                                "",
                                ""
                            )
                        ),
                    },
                    account.Version,
                    null,
                    host.State.Base.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );

        // It steps up at Primary only.
        JsonElement refused = await ErrorBodyAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { }
            ),
            HttpStatusCode.Unauthorized
        );
        Assert.Equal(["totp"], Strings(refused.GetProperty("methods")));

        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            device,
            await ChangeProofAsync(caller, host, secret)
        );
        refused = await ErrorBodyAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { }
            ),
            HttpStatusCode.Unauthorized
        );
        Assert.Equal(
            ["totp", "passkey"],
            Strings(refused.GetProperty("methods"))
        );
    }

    [Fact]
    public async Task ElevateRefusesAnAccountChangeProofBeforeTheSessionStore()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        var elevations = new List<string>();
        await StartAccountChangeAsync(
            host,
            policies,
            identity: options =>
                options.ElevationLifetime = TimeSpan.FromMinutes(5),
            after: services =>
            {
                services.RemoveAll<IInteractiveSessionStore>();
                services.AddSingleton(
                    ElevationRecorder.Create(
                        (IInteractiveSessionStore)host.State.Base.Store,
                        elevations
                    )
                );
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );

        // A store that would consume it never sees it, and it stays unspent.
        host.State.Base.Clock.Advance();
        string proof = await ChangeProofAsync(caller, host, secret);
        Assert.Equal(
            "Authentication.InvalidProof",
            await SessionCodeAsync(
                await caller.SendAsync(
                    "/auth/session/" + caller.Path + "/elevate",
                    new { proof }
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Empty(elevations);
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, proof)
            )
        );
    }

    [Fact]
    public async Task AFreshFactorPasswordChangeTakesOnlyThisSessionsAccountChangeProof()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies
        {
            AccountChange = new(
                AccountChangeMode.FreshFactor,
                AccountChangeRemovalLevel.MatchRemoved
            ),
        };
        await StartAccountChangeAsync(host, policies);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        object change = new
        {
            currentPassword = StoredPassword,
            newPassword = "a fresh horse battery",
        };

        // A Primary account change proof minted while the subject had no
        // factor; the TOTP is written past the service, so it survives.
        string primary = await ProofOfAsync(
            await caller.SendAsync(
                Identity + "/reauthentication/password",
                new
                {
                    password = StoredPassword,
                    purpose = AccountChangePurpose,
                }
            )
        );
        string secret = Totp.CreateSecret();
        AuthenticationAccount account = await AccountAsync(host);
        Assert.True(
            await host.State.Base.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            secret,
                            0,
                            host.State.Base.Clock.GetUtcNow()
                        ),
                    },
                    account.Version,
                    null,
                    host.State.Base.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );

        // Primary is no longer a step-up method of this subject: invalid,
        // as the assurance wrapper answers on the other routes.
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/password",
                    change,
                    (StepUpHeader, primary)
                ),
                HttpStatusCode.BadRequest
            )
        );

        // A plain proof: refused, unspent.
        host.State.Base.Clock.Advance();
        string plain = await TotpStepUpAsync(caller, host, secret);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/password",
                    change,
                    (StepUpHeader, plain)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "true",
            await TextAsync(
                await caller.SendAsync(
                    "/account-change-test/accept",
                    new { },
                    (StepUpHeader, plain)
                )
            )
        );

        // Another session's proof, and more than one header value.
        host.State.Base.Clock.Advance();
        string theirs = await ChangeProofAsync(other, host, secret);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/password",
                    change,
                    (StepUpHeader, theirs)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/password",
                    change,
                    (StepUpHeader, theirs),
                    (StepUpHeader, theirs)
                ),
                HttpStatusCode.BadRequest
            )
        );

        // This session's own proof changes it.
        host.State.Base.Clock.Advance();
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/password",
                change,
                (StepUpHeader, await ChangeProofAsync(caller, host, secret))
            )
        );
    }

    [Fact]
    public async Task AnEnrollmentIsCountedOnce()
    {
        await using var host = new HttpFixture { PreserveContext = true };
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(host, policies);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );
        var counted = new ConcurrentQueue<(string, string)>();
        using MeterListener listener = ListenChecks(counted);

        // Begin and completion check the same proof; the pass counts once.
        host.State.Base.Clock.Advance();
        await EnrollPasskeyAsync(
            caller,
            device,
            await ChangeProofAsync(caller, host, secret)
        );
        Assert.Equal([("enroll", "allowed")], counted);
    }

    [Fact]
    public async Task TwoRequestsWithOneProofMakeOneChangeAndOneConflict()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        SpendRace race = new();
        await StartAccountChangeAsync(host, policies, after: services =>
        {
            services.RemoveAll<IStrongAuthenticationStore>();
            services.AddSingleton(
                SpendRaceStore.Create(host.State.Base.Store, race)
            );
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );
        host.State.Base.Clock.Advance();
        string proof = await ChangeProofAsync(caller, host, secret);

        // The second request runs whole while the first is about to spend
        // the proof: both read it unspent, one commit wins.
        HttpResponseMessage? second = null;
        race.Interleave = async () =>
            second = await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, proof)
            );
        Assert.Equal(
            "Authentication.Conflict",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.Conflict
            )
        );
        Assert.NotNull(second);
        Assert.Equal(
            10,
            (await ValueAsync(second)).GetProperty("codes").GetArrayLength()
        );
    }

    [Fact]
    public async Task AnAccountChangeProofIsRefusedUnspentByActionVerification()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(host, projects, identity: options =>
            options.AccountChange.Mode = AccountChangeMode.FreshFactor
        );
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        string proof = await ChangeProofAsync(caller, host, secret);

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync("/projects/" + id + "/delete", new { })
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase = "Billing API",
                    },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, proof)
            )
        );
    }

    [Fact]
    public async Task AnAccountChangeProofIsRefusedUnspentUnderAStepUpAccessRule()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies();
        await StartAccountChangeAsync(
            host,
            policies,
            more: ZoneServices(
                host,
                peer,
                ZoneRule(AccessOutcome.RequireMultiFactor, AccessPoint.StepUp)
            )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );
        host.State.Base.Clock.Advance();
        string proof = await ChangeProofAsync(caller, host, secret);

        // The StepUp point raises a MultiFactor floor outside the zone; the
        // proof meets it, but only its own change may spend it.
        peer.Address = ZoneOutside;
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/account-change-test/accept",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.NotEmpty(await ZoneRowsAsync(host));
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, proof)
            )
        );
    }

    [Fact]
    public async Task SessionModeStoresNoneOfTheNewMembers()
    {
        await using var host = new HttpFixture();
        await StartAccountChangeAsync(host, new AccountChangePolicies());
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);

        // New codes, a completion left unspent and an enrollment challenge.
        host.State.Base.Clock.Advance();
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
            )
        );
        host.State.Base.Clock.Advance();
        await TotpStepUpAsync(caller, host, secret);
        host.State.Base.Clock.Advance();
        string challengeId = (
            await ValueAsync(
                await caller.SendAsync(
                    Identity + "/factors/passkeys/enrollment",
                    new { },
                    (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
                )
            )
        )
            .GetProperty("challengeId")
            .GetString()!;

        AuthenticationAccount account = await AccountAsync(host);
        Assert.NotEmpty(account.Completions);
        AuthenticationChallenge? challenge =
            await host.State.Base.Store.ReadChallengeAsync(
                challengeId,
                default
            );
        Assert.NotNull(challenge);
        string stored =
            JsonSerializer.Serialize(account)
            + JsonSerializer.Serialize(challenge);
        foreach (
            string member in new[]
            {
                "EnrollmentAssurance",
                "CooldownStartsAt",
                "RecoveryIssuedAt",
                "RecoveryIssueAssurance",
                "RecoveryCooldownStartsAt",
                "AccountChange",
                "FactorId",
            }
        )
        {
            Assert.DoesNotContain(
                "\"" + member + "\":",
                stored,
                StringComparison.Ordinal
            );
        }
        await using StrongAuthenticationTests.AuthenticationContext read =
            host.State.Base.Factory.CreateDbContext();
        Assert.False(
            await read.Set<AuthenticationAuditRecord>()
                .AnyAsync(row =>
                    row.EventCode.StartsWith(
                        "Authentication.AccountChangeProof"
                    )
                )
        );
    }

    [Fact]
    public async Task ADeviceKeyAccountChangeProofWaitsForItsCooldown()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies
        {
            AllowedFactors =
                new MfaPolicy().AllowedFactors
                | StrongAuthenticationMethods.DeviceKey,
        };
        await StartAccountChangeAsync(
            host,
            policies,
            identity: DeviceKeyIdentity(null),
            more: DeviceKeyServices
        );
        using ECDsa key = NewDeviceKey();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        policies.AccountChange = new(
            AccountChangeMode.FreshFactor,
            AccountChangeRemovalLevel.MatchRemoved
        );
        // A first factor on the Primary session: its cooldown starts now at
        // Primary. A TOTP from before is written past the service.
        string keyId = await EnrollDeviceKeyAsync(caller, key);
        AuthenticationAccount account = await AccountAsync(host);
        Assert.True(
            await host.State.Base.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            Totp.CreateSecret(),
                            0,
                            host.State.Base.Clock.GetUtcNow().AddDays(-30)
                        ),
                    },
                    account.Version,
                    null,
                    host.State.Base.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );

        // Its proof reaches MultiFactor, but the key came in at Primary: it
        // cannot remove the TOTP within the cooldown.
        host.State.Base.Clock.Advance();
        JsonElement begun = await ValueAsync(
            await caller.SendAsync(
                DeviceKeyStepUp,
                new { keyId, purpose = AccountChangePurpose }
            )
        );
        string proof = await ProofOfAsync(
            await caller.SendAsync(
                DeviceKeyStepUp + "/complete",
                new
                {
                    challengeId = begun.GetProperty("challengeId").GetString(),
                    signature = DeviceKeyHarness.Sign(key, MessageOf(begun)),
                }
            )
        );
        JsonElement waiting = await ErrorBodyAsync(
            await caller.DeleteAsync(
                Identity + "/factors/totp",
                (StepUpHeader, proof)
            ),
            HttpStatusCode.Conflict
        );
        Assert.Equal(
            "Authentication.RecentFactorCooldown",
            waiting.GetProperty("code").GetString()
        );
    }

    [Fact]
    public async Task APasswordChangeRequiredSessionOnDeviceKeyStepUpIsRefusedAsBefore()
    {
        await using var host = new HttpFixture();
        var policies = new AccountChangePolicies
        {
            AllowedFactors =
                new MfaPolicy().AllowedFactors
                | StrongAuthenticationMethods.DeviceKey,
        };
        IdentityFactsSource facts = Admitted(host);
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.PasswordChangeRequired,
                TimeSpan.FromHours(1)
            ),
        };
        await StartAccountChangeAsync(
            host,
            policies,
            facts,
            identity: DeviceKeyIdentity(null),
            more: DeviceKeyServices
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string restricted = await RestrictedShapeAsync(caller);

        // Session mode with the purpose, FreshFactor mode without it, and
        // completions of challenges that are not account change ones.
        object complete = new { challengeId = "none", signature = "AAAA" };
        (string Path, object Session, object Fresh)[] requests =
        [
            (
                DeviceKeyStepUp,
                new { keyId = "none", purpose = AccountChangePurpose },
                new { keyId = "none" }
            ),
            (DeviceKeyStepUp + "/complete", complete, complete),
        ];
        foreach (AccountChangeMode mode in Enum.GetValues<AccountChangeMode>())
        {
            policies.AccountChange = new(
                mode,
                AccountChangeRemovalLevel.MatchRemoved
            );
            foreach ((string path, object session, object fresh) in requests)
            {
                Assert.Equal(
                    restricted,
                    await ShapeAsync(
                        await caller.SendAsync(
                            path,
                            mode == AccountChangeMode.FreshFactor
                                ? fresh
                                : session
                        )
                    )
                );
            }
        }
    }

    [Theory]
    [InlineData(AccountChangeMode.Session)]
    [InlineData(AccountChangeMode.FreshFactor)]
    public async Task AHostScopeRegisteredAfterIdentityFailsStartOnlyInFreshFactorMode(
        AccountChangeMode mode
    )
    {
        await using var host = new HttpFixture();
        Task start = StartAccountChangeAsync(
            host,
            new AccountChangePolicies(),
            identity: options => options.AccountChange.Mode = mode,
            after: services =>
            {
                services.AddScoped<AuthenticationActorScope>();
                services.RemoveAll<IStrongAuthenticationAuthority>();
                services.AddScoped<IStrongAuthenticationAuthority>(
                    provider => new HostAuthority(
                        new TasselliHttpAuthenticationAuthority(
                            provider.GetRequiredService<IHttpContextAccessor>(),
                            provider.GetRequiredService<TasselliAuthenticationPolicy>()
                        )
                    )
                );
            }
        );
        if (mode == AccountChangeMode.Session)
        {
            await start;
            return;
        }
        Exception error = await Assert.ThrowsAnyAsync<Exception>(() => start);
        Assert.Contains(
            "AuthenticationActorScope",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    public async Task The_state_says_whether_a_recovery_session_may_replace_a_factor(
        bool replacement,
        bool recovery,
        bool expected
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                options.Mfa.Required = true;
                options.AllowRecoveryFactorReplacement = replacement;
            }
        );
        string secret = await host.SeedFactorsAsync();
        LoginClient client = recovery
            ? await RecoveryLoginAsync(host, RecoveryCode)
            : await TotpLoginAsync(host, secret);

        JsonElement mfa = (
            await LoginHost.ValueAsync(
                await client.SendAsync("/auth/identity/state")
            )
        ).GetProperty("mfa");

        Assert.Equal(
            expected,
            mfa.TryGetProperty("recoveryReplacement", out JsonElement value)
        );
        Assert.True(!expected || value.GetBoolean());
    }

    // New recovery codes through a TOTP account change proof; returns them.
    private static async Task<string[]> RegenerateWithTotpAsync(
        LoginHost host,
        LoginClient client,
        string secret
    )
    {
        host.F.Clock.Advance();
        client.Headers[StepUpHeader] = await LoginChangeProofAsync(
            host,
            client,
            secret
        );
        try
        {
            return
            [
                .. (
                    await LoginHost.ValueAsync(
                        await client.PostAsync(
                            Identity + "/factors/recovery-codes",
                            new { }
                        )
                    )
                )
                    .GetProperty("codes")
                    .EnumerateArray()
                    .Select(code => code.GetString()!),
            ];
        }
        finally
        {
            client.Headers.Remove(StepUpHeader);
        }
    }

    private static Task<LoginHost> StartRecoveryAsync(
        AccountChangeRemovalLevel removal
    ) =>
        LoginHost.StartAsync(identity: options =>
        {
            options.Mfa.Required = true;
            options.AllowRecoveryFactorReplacement = true;
            options.AccountChange.Mode = AccountChangeMode.FreshFactor;
            options.AccountChange.RemovalLevel = removal;
            options.AccountChange.RecentFactorCooldown = TimeSpan.FromHours(1);
        });

    // Old user-verified passkeys and, when the account has no codes yet, the
    // recovery code, all written without provenance, on a seeded account.
    private static async Task SeedRecoveryAsync(
        LoginHost host,
        params string[] passkeys
    )
    {
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.True(
            await host.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Passkeys =
                        [
                            .. passkeys.Select(id => new PasskeyCredential(
                                id,
                                "Old phone",
                                "public",
                                host.F.Clock.GetUtcNow().AddDays(-30),
                                0,
                                [],
                                true,
                                false,
                                false,
                                "",
                                ""
                            )),
                        ],
                        RecoveryHashes = account.RecoveryHashes.IsDefaultOrEmpty
                            ? [AuthenticationRules.Hash(RecoveryCode)]
                            : account.RecoveryHashes,
                    },
                    account.Version,
                    null,
                    host.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
    }

    private static async Task<LoginClient> RecoveryLoginAsync(
        LoginHost host,
        string code
    )
    {
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;
        client.Remember(
            await LoginHost.ValueAsync(
                await client.SecondFactorAsync(
                    "recovery",
                    continuation,
                    code,
                    InteractiveSessionService.NewRequestId()
                )
            )
        );
        return client;
    }

    private static async Task<LoginClient> TotpLoginAsync(
        LoginHost host,
        string secret
    )
    {
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;
        client.Remember(
            await LoginHost.ValueAsync(
                await client.SecondFactorAsync(
                    "totp",
                    continuation,
                    host.Code(secret),
                    InteractiveSessionService.NewRequestId()
                )
            )
        );
        return client;
    }

    // A replacement TOTP from a Recovery session; returns its secret.
    private static async Task<string> RecoveryTotpAsync(
        LoginHost host,
        LoginClient recovery
    )
    {
        JsonElement totp = await LoginHost.ValueAsync(
            await recovery.PostAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "New phone" }
            )
        );
        string secret = totp.GetProperty("sharedSecret").GetString()!;
        await LoginHost.ValueAsync(
            await recovery.PostAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.Code(secret),
                }
            )
        );
        return secret;
    }

    private static async Task<string> LoginChangeProofAsync(
        LoginHost host,
        LoginClient client,
        string secret
    )
    {
        JsonElement challenge = await LoginHost.ValueAsync(
            await client.PostAsync(
                Identity + "/step-up/totp",
                new { purpose = AccountChangePurpose }
            )
        );
        return (
            await LoginHost.ValueAsync(
                await client.PostAsync(
                    Identity + "/step-up/totp/complete",
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                        code = host.Code(secret),
                    }
                )
            )
        )
            .GetProperty("proof")
            .GetString()!;
    }

    private static async Task<HttpResponseMessage> RemoveWithProofAsync(
        LoginHost host,
        LoginClient client,
        string secret,
        string factorId
    )
    {
        host.F.Clock.Advance();
        client.Headers[StepUpHeader] = await LoginChangeProofAsync(
            host,
            client,
            secret
        );
        try
        {
            return await client.DeleteAsync(Identity + "/factors/" + factorId);
        }
        finally
        {
            client.Headers.Remove(StepUpHeader);
        }
    }

    private static async Task AssertProofRequiredAsync(Caller caller) =>
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Unauthorized
            )
        );

    // The account change checks; only the tests of this class make them,
    // and a class runs its tests one at a time.
    // The meter is shared by the process, so only the checks of this test's own
    // flow count. The host needs PreserveContext.
    private static MeterListener ListenChecks(
        ConcurrentQueue<(string, string)> counted
    )
    {
        CountedHere.Value = counted;
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, source) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name == "tasselli.account_change.checks"
                )
                {
                    source.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (_, _, tags, _) =>
            {
                if (CountedHere.Value != counted)
                {
                    return;
                }
                string operation = "";
                string outcome = "";
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag.Key == "operation")
                    {
                        operation = (string)tag.Value!;
                    }
                    else if (tag.Key == "outcome")
                    {
                        outcome = (string)tag.Value!;
                    }
                }
                counted.Enqueue((operation, outcome));
            }
        );
        listener.Start();
        return listener;
    }

    // The identity and password routes with a stored password, a policy
    // provider that sets the account change rule per call, and two probes:
    // an accept-only host endpoint and a host endpoint that calls the
    // service it resolves.
    private static Task StartAccountChangeAsync(
        HttpFixture host,
        AccountChangePolicies policies,
        IdentityFactsSource? facts = null,
        Action<TasselliIdentityOptions>? identity = null,
        Action<IServiceCollection>? more = null,
        Action<IServiceCollection>? after = null,
        Action<WebApplication>? map = null
    )
    {
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        return StartIdentityAsync(
            host,
            facts ?? Admitted(host),
            configure: identity,
            more: services =>
            {
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                services.AddSingleton<IIdentityPolicyProvider>(policies);
                more?.Invoke(services);
            },
            after: after,
            map: app =>
            {
                map?.Invoke(app);
                app.MapTasselliPasswordRoutes();
                app.MapPost(
                        "/account-change-test/accept",
                        (AuthenticationActorScope scope) =>
                            Results.Text(
                                scope.StepUp is null ? "false" : "true"
                            )
                    )
                    .AcceptTasselliStepUp();
                app.MapPost(
                        "/account-change-test/regenerate",
                        async (
                            HttpContext http,
                            StrongAuthenticationService service
                        ) =>
                        {
                            try
                            {
                                await service.RegenerateRecoveryCodesAsync(
                                    http.RequestAborted
                                );
                                return Results.Text("regenerated");
                            }
                            catch (StrongAuthenticationException error)
                            {
                                return Results.Text(error.Code);
                            }
                        }
                    )
                    .RequireAuthorization();
            }
        );
    }

    private static async Task EnrollTotpWithProofAsync(
        Caller caller,
        HttpFixture host,
        string proof
    )
    {
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" },
                (StepUpHeader, proof)
            )
        );
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.State.Base.Code(
                        totp.GetProperty("sharedSecret").GetString()!
                    ),
                }
            )
        );
    }

    // A passkey enrollment whose begin carries proof; the completion relies
    // on the proof the begin recorded.
    private static async Task EnrollPasskeyAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device,
        string proof
    ) =>
        await ValueAsync(
            await CompleteChangeEnrollmentAsync(
                caller,
                device,
                await ValueAsync(
                    await caller.SendAsync(
                        Identity + "/factors/passkeys/enrollment",
                        new { },
                        (StepUpHeader, proof)
                    )
                )
            )
        );

    private static Task<HttpResponseMessage> CompleteChangeEnrollmentAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device,
        JsonElement registration
    )
    {
        using var credential = JsonDocument.Parse(
            device.Register(registration.GetProperty("publicKey").GetRawText())
        );
        return caller.SendAsync(
            Identity + "/factors/passkeys/enrollment/complete",
            new
            {
                challengeId = registration
                    .GetProperty("challengeId")
                    .GetString(),
                credential = credential.RootElement.Clone(),
                name = "Phone",
            }
        );
    }

    private static async Task<string> ChangeProofAsync(
        Caller caller,
        HttpFixture host,
        string secret
    )
    {
        JsonElement challenge = await ValueAsync(
            await caller.SendAsync(
                Identity + "/step-up/totp",
                new { purpose = AccountChangePurpose }
            )
        );
        JsonElement proof = await ValueAsync(
            await caller.SendAsync(
                Identity + "/step-up/totp/complete",
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                    code = host.State.Base.Code(secret),
                }
            )
        );
        Assert.Equal("multiFactor", proof.GetProperty("assurance").GetString());
        return proof.GetProperty("proof").GetString()!;
    }

    private static async Task<string> PasskeyChangeProofAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        JsonElement options = await ValueAsync(
            await caller.SendAsync(
                Identity + "/step-up/passkey",
                new { purpose = AccountChangePurpose }
            )
        );
        using var credential = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        JsonElement proof = await ValueAsync(
            await caller.SendAsync(
                Identity + "/step-up/passkey/complete",
                new
                {
                    challengeId = options
                        .GetProperty("challengeId")
                        .GetString(),
                    credential = credential.RootElement.Clone(),
                }
            )
        );
        Assert.Equal(
            "phishingResistant",
            proof.GetProperty("assurance").GetString()
        );
        return proof.GetProperty("proof").GetString()!;
    }

    // A refused proof is spent: the same proof is then invalid.
    private static async Task AssertChangeRefusedThenSpentAsync(
        Caller caller,
        string proof,
        string level
    )
    {
        JsonElement refused = await ErrorBodyAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, proof)
            ),
            HttpStatusCode.Unauthorized
        );
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            refused.GetProperty("code").GetString()
        );
        Assert.Equal(level, refused.GetProperty("level").GetString());
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    private static async Task<string> FactorIdAsync(
        Caller caller,
        string method
    )
    {
        JsonElement factors = await ValueAsync(
            await caller.SendAsync(Identity + "/factors")
        );
        return factors
            .EnumerateArray()
            .First(factor => factor.GetProperty("method").GetString() == method)
            .GetProperty("id")
            .GetString()!;
    }

    private static async Task<string> ProofOfAsync(
        HttpResponseMessage response
    ) => (await ValueAsync(response)).GetProperty("proof").GetString()!;

    private static async Task<AuthenticationAccount> AccountAsync(
        HttpFixture host
    )
    {
        using IServiceScope scope = host.App.Services.CreateScope();
        return (
            await scope
                .ServiceProvider.GetRequiredService<IStrongAuthenticationStore>()
                .ReadAsync(host.State.Base.Subject, default)
        )!;
    }

    // A refusal as the client sees it: status, headers and body, with the
    // trace id blanked, for a byte-for-byte comparison.
    private static async Task<string> ShapeAsync(HttpResponseMessage response)
    {
        using (response)
        {
            string body = await response.Content.ReadAsStringAsync();
            return (int)response.StatusCode
                + "\n"
                + string.Join(
                    "\n",
                    response
                        .Headers.Concat(response.Content.Headers)
                        .Select(header =>
                            header.Key + ": " + string.Join(",", header.Value)
                        )
                        .Order(StringComparer.Ordinal)
                )
                + "\n"
                + TraceId().Replace(body, "\"traceId\":\"\"");
        }
    }

    [GeneratedRegex("\"traceId\":\"[^\"]*\"")]
    private static partial Regex TraceId();

    // What a PasswordChangeRequired session gets from an identity route
    // that does not admit its kind, as every step-up route did before.
    private static async Task<string> RestrictedShapeAsync(Caller caller)
    {
        string shape = await ShapeAsync(
            await caller.DeleteAsync(Identity + "/factors/none")
        );
        Assert.StartsWith("403\n", shape, StringComparison.Ordinal);
        Assert.Contains(
            "\"code\":\"Authentication.SessionRestricted\"",
            shape,
            StringComparison.Ordinal
        );
        return shape;
    }

    // The error code of a session route, flat or in the result envelope.
    private static async Task<string> SessionCodeAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(response.StatusCode == status, body);
            using var json = JsonDocument.Parse(body);
            JsonElement root = json.RootElement;
            return (
                root.TryGetProperty("error", out JsonElement error)
                && error.ValueKind == JsonValueKind.Object
                    ? error.GetProperty("code")
                    : root.GetProperty("code")
            ).GetString()!;
        }
    }

    private static async Task<JsonElement> ErrorBodyAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(status == response.StatusCode, body);
            using var json = JsonDocument.Parse(body);
            return json.RootElement.GetProperty("error").Clone();
        }
    }

    private static async Task<string> TextAsync(HttpResponseMessage response)
    {
        using (response)
        {
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(response.IsSuccessStatusCode, body);
            return body;
        }
    }

    // Forwards every call to the session store and records each elevation
    // it is asked for. Not sealed: DispatchProxy derives from it.
    public class ElevationRecorder : DispatchProxy
    {
        private IInteractiveSessionStore _inner = null!;
        private List<string> _elevations = null!;

        public static IInteractiveSessionStore Create(
            IInteractiveSessionStore inner,
            List<string> elevations
        )
        {
            IInteractiveSessionStore proxy = Create<
                IInteractiveSessionStore,
                ElevationRecorder
            >();
            var self = (ElevationRecorder)(object)proxy;
            self._inner = inner;
            self._elevations = elevations;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (
                method?.Name
                    == nameof(IInteractiveSessionStore.ElevateSessionAsync)
                && args?[0] is SessionElevationRequest request
            )
            {
                _elevations.Add(request.ProofHash);
            }
            try
            {
                return method!.Invoke(_inner, args);
            }
            catch (TargetInvocationException error)
                when (error.InnerException is not null)
            {
                throw error.InnerException;
            }
        }
    }

    // Forwards every call to the store; while armed, the first spend of an
    // account change proof runs the interleaved request before it commits.
    // Not sealed: DispatchProxy derives from it.
    public class SpendRaceStore : DispatchProxy
    {
        private IStrongAuthenticationStore _inner = null!;
        private SpendRace _race = null!;

        public static IStrongAuthenticationStore Create(
            IStrongAuthenticationStore inner,
            object race
        )
        {
            IStrongAuthenticationStore proxy = Create<
                IStrongAuthenticationStore,
                SpendRaceStore
            >();
            var self = (SpendRaceStore)(object)proxy;
            self._inner = inner;
            self._race = (SpendRace)race;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (
                method?.Name
                    == nameof(IStrongAuthenticationStore.TryCommitAsync)
                && _race.Interleave is { } interleave
                && args?[0] is AuthenticationCommit commit
                && commit.EventCode.StartsWith(
                    "Authentication.AccountChangeProof",
                    StringComparison.Ordinal
                )
            )
            {
                _race.Interleave = null;
                return InterleaveAsync(interleave, method, args);
            }
            return Forward(method!, args);
        }

        private async Task<bool> InterleaveAsync(
            Func<Task> interleave,
            MethodInfo method,
            object?[] args
        )
        {
            await interleave();
            return await (Task<bool>)Forward(method, args)!;
        }

        private object? Forward(MethodInfo method, object?[]? args)
        {
            try
            {
                return method.Invoke(_inner, args);
            }
            catch (TargetInvocationException error)
                when (error.InnerException is not null)
            {
                throw error.InnerException;
            }
        }
    }

    // A product policy whose account change rule the test sets between
    // requests; null keeps the host options.
    // A host's own authority: the same actor and policy, another type.
    private sealed class HostAuthority(IStrongAuthenticationAuthority inner)
        : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) => inner.AuthorizeAsync(actor, subject, operation, cancellationToken);
    }

    private sealed class SpendRace
    {
        public Func<Task>? Interleave { get; set; }
    }

    private sealed class PrincipalMemo
    {
        public SessionPrincipal? Principal { get; set; }
    }

    // Tasselli's source until the provider fails, then the principal it
    // last resolved.
    private sealed class HostPrincipals(
        ISessionPrincipalSource inner,
        AccountChangePolicies policies,
        PrincipalMemo last
    ) : ISessionPrincipalSource
    {
        public Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => ResolveAsync(subject, applicationId, null, cancellationToken);

        public async Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject subject,
            string applicationId,
            string? clientId,
            CancellationToken cancellationToken
        )
        {
            if (policies.Failure is not null)
            {
                return last.Principal;
            }
            last.Principal = await inner.ResolveAsync(
                subject,
                applicationId,
                clientId,
                cancellationToken
            );
            return last.Principal;
        }
    }

    private sealed class AccountChangePolicies : IIdentityPolicyProvider
    {
        public AccountChangePolicy? AccountChange { get; set; }

        public StrongAuthenticationMethods? AllowedFactors { get; set; }

        public Exception? Failure { get; set; }

        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new PasswordPolicy(8, 256));

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) =>
            Failure is { } failure
                ? ValueTask.FromException<MfaPolicy>(failure)
                : ValueTask.FromResult(
                    AllowedFactors is { } allowed
                        ? new MfaPolicy
                        {
                            AccountChange = AccountChange,
                            AllowedFactors = allowed,
                        }
                        : new MfaPolicy { AccountChange = AccountChange }
                );
    }
}
