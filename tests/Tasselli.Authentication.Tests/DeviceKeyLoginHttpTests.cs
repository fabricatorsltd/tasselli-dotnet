using System.Buffers.Text;
using System.Collections.Immutable;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// RFC 0006, Login on this device and Factor on another client, over HTTP and
// the real stores: the upgrade a device asks for by naming its key, and the
// key a login on its own client must sign when it is the subject's only
// allowed factor under required MFA, whichever rule makes MFA required.
public sealed class DeviceKeyLoginHttpTests
{
    private const string Identity = "/auth/identity";
    private const string Recovery = "0123456789ABCDEF0123456789ABCDEF";
    private const string Outside = "203.0.113.50";
    private const string Inside = "198.51.100.7";

    public static TheoryData<Source, Where, bool> Matrix
    {
        get
        {
            TheoryData<Source, Where, bool> data = [];
            foreach (Source source in Enum.GetValues<Source>())
            {
                foreach (Where where in Enum.GetValues<Where>())
                {
                    foreach (bool upgrade in new[] { false, true })
                    {
                        data.Add(source, where, upgrade);
                    }
                }
            }
            return data;
        }
    }

    [Fact]
    public async Task ANamedKeyUpgradesAPasswordLoginAndSignsIt()
    {
        await using LoginHost host = await StartAsync(keys: options =>
            options.AllowLoginSecondFactor = true
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync(deviceKey: DeviceKeyHarness.KeyId(key))
        );

        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        Assert.Equal(["deviceKey"], Strings(prompt.GetProperty("methods")));
        string continuation = prompt.GetProperty("continuation").GetString()!;
        JsonElement challenge = await BeginAsync(
            client,
            continuation,
            DeviceKeyHarness.KeyId(key)
        );
        Assert.Equal(
            ["challengeId", "message", "expiresAt"],
            challenge.EnumerateObject().Select(value => value.Name)
        );
        string[] lines = MessageLines(challenge);
        Assert.Equal("tasselli-device-key/1", lines[0]);
        Assert.Equal("purpose:login", lines[1]);
        Assert.Equal("client:ios", lines[2]);
        Assert.Equal("key:" + DeviceKeyHarness.KeyId(key), lines[3]);
        // The hash of the pre-login binding, which the client never sees.
        Assert.Matches("^binding:[0-9a-f]{64}$", lines[4]);

        JsonElement value = await LoginHost.ValueAsync(
            await CompleteAsync(client, continuation, challenge, key)
        );
        client.Remember(value);

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.Equal("multiFactor", await AssuranceAsync(client));
        // The continuation is spent.
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(
                await CompleteAsync(client, continuation, challenge, key),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Theory]
    [InlineData(true, "absent")]
    [InlineData(true, "unknown")]
    [InlineData(true, "other-client")]
    [InlineData(false, "named")]
    public async Task AnUnusableNameIsIgnoredAndTheLoginGoesOnAsWithoutIt(
        bool upgrade,
        string name
    )
    {
        await using LoginHost host = await StartAsync(keys: options =>
            options.AllowLoginSecondFactor = upgrade
        );
        using ECDsa key = NewKey();
        using ECDsa other = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(
            host,
            key,
            name == "other-client" ? "android" : "ios"
        );
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        string? named = name switch
        {
            "absent" => null,
            "unknown" => DeviceKeyHarness.KeyId(other),
            _ => DeviceKeyHarness.KeyId(key),
        };
        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync(deviceKey: named)
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        client.Remember(value);
        Assert.Equal("primary", await AssuranceAsync(client));
    }

    [Fact]
    public async Task ABrowserAndAnotherNativeClientIgnoreTheNameAndNeverSeeTheRoutes()
    {
        await using LoginHost host = await StartAsync(keys: options =>
            options.AllowLoginSecondFactor = true
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        string keyId = DeviceKeyHarness.KeyId(key);

        LoginClient browser = await host.ClientAsync(SessionProfile.Browser);
        JsonElement signed = await LoginHost.ValueAsync(
            await browser.LoginAsync(deviceKey: keyId)
        );
        Assert.Equal("signedIn", signed.GetProperty("status").GetString());
        // The route is not mapped on the browser profile.
        using HttpResponseMessage missing = await browser.PostAsync(
            browser.Path("/second-factor/device-key"),
            new { continuation = "x", keyId }
        );
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);

        LoginClient android = await host.ClientAsync(
            SessionProfile.Native,
            "android"
        );
        JsonElement other = await LoginHost.ValueAsync(
            await android.LoginAsync(deviceKey: keyId)
        );
        Assert.Equal("signedIn", other.GetProperty("status").GetString());
    }

    [Fact]
    public async Task AKeyOfAnotherClientIsNotOfferedByAContinuation()
    {
        await using LoginHost host = await StartAsync(identity: options =>
            options.Mfa.Required = false
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        string totp = await SeedTotpAsync(host);
        LoginClient android = await host.ClientAsync(
            SessionProfile.Native,
            "android"
        );
        JsonElement prompt = await LoginHost.ValueAsync(
            await android.LoginAsync()
        );

        Assert.Equal(
            ["totp", "recovery"],
            Strings(prompt.GetProperty("methods"))
        );
        Assert.NotNull(totp);
        using HttpResponseMessage refused = await android.PostAsync(
            android.Path("/second-factor/device-key"),
            new
            {
                continuation = prompt.GetProperty("continuation").GetString(),
                keyId = DeviceKeyHarness.KeyId(key),
            }
        );
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await CodeAsync(refused, HttpStatusCode.Forbidden)
        );
    }

    [Fact]
    public async Task ABadSignatureIsInvalidProofAndARememberRequestIsRefusedFirst()
    {
        await using LoginHost host = await StartAsync(keys: options =>
            options.AllowLoginSecondFactor = true
        );
        using ECDsa key = NewKey();
        using ECDsa other = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        string keyId = DeviceKeyHarness.KeyId(key);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync(deviceKey: keyId)
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        JsonElement challenge = await BeginAsync(client, continuation, keyId);

        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(
                await CompleteAsync(client, continuation, challenge, other),
                HttpStatusCode.BadRequest
            )
        );
        // A device key never remembers a device, and nothing is spent saying
        // so: the same challenge still completes.
        Assert.Equal(
            "Authentication.InvalidInput",
            await CodeAsync(
                await CompleteAsync(
                    client,
                    continuation,
                    challenge,
                    key,
                    remember: true
                ),
                HttpStatusCode.BadRequest
            )
        );
        JsonElement value = await LoginHost.ValueAsync(
            await CompleteAsync(client, continuation, challenge, key)
        );
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task RequiredMfaAsksTheOwningClientForItsKeyAndSetsUpAnyOther(
        Source source,
        Where where,
        bool upgrade
    )
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartSourceAsync(
            source,
            upgrade,
            peer
        );
        using ECDsa key = NewKey();
        if (source == Source.Roles)
        {
            host.Facts.Principals[host.F.Subject] = new(
                host.F.Subject,
                ["staff"]
            );
        }
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        await SeedRecoveryAsync(host);
        string keyId = DeviceKeyHarness.KeyId(key);
        LoginClient client = where switch
        {
            Where.Owner => await host.ClientAsync(SessionProfile.Native),
            Where.OtherNative => await host.ClientAsync(
                SessionProfile.Native,
                "android"
            ),
            _ => await host.ClientAsync(SessionProfile.Browser),
        };
        // The device names its key when it can: whether or not the option
        // is on, a required key is asked for.
        string? named = where == Where.Browser ? null : keyId;

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync(deviceKey: named)
        );

        if (where == Where.Owner)
        {
            Assert.Equal(
                "secondFactorRequired",
                value.GetProperty("status").GetString()
            );
            Assert.Equal(
                ["deviceKey", "recovery"],
                Strings(value.GetProperty("methods"))
            );
            string continuation = value
                .GetProperty("continuation")
                .GetString()!;
            JsonElement challenge = await BeginAsync(
                client,
                continuation,
                keyId
            );
            JsonElement signed = await LoginHost.ValueAsync(
                await CompleteAsync(client, continuation, challenge, key)
            );
            client.Remember(signed);
            Assert.Equal("signedIn", signed.GetProperty("status").GetString());
            Assert.Equal("multiFactor", await AssuranceAsync(client));

            // A recovery code stands in for the key, whichever rule asks it.
            LoginClient again = await host.ClientAsync(SessionProfile.Native);
            JsonElement second = await LoginHost.ValueAsync(
                await again.LoginAsync(deviceKey: named)
            );
            JsonElement recovered = await LoginHost.ValueAsync(
                await again.SecondFactorAsync(
                    "recovery",
                    second.GetProperty("continuation").GetString()!,
                    Recovery,
                    InteractiveSessionService.NewRequestId()
                )
            );
            again.Remember(recovered);
            Assert.Equal(
                "signedIn",
                recovered.GetProperty("status").GetString()
            );
            Assert.Equal("recovery", await AssuranceAsync(again));
            return;
        }

        // No key counts here: never a Primary session that passes, and never
        // a second factor asked for.
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.True(
            IsSetup(value.GetProperty("session").GetProperty("restriction")),
            value.GetRawText()
        );
        Assert.DoesNotContain("deviceKey", value.GetRawText());
        client.Remember(value);
        if (source != Source.Access)
        {
            JsonElement mfa = (await StateAsync(client)).GetProperty("mfa");
            Assert.True(mfa.GetProperty("setupRequired").GetBoolean());
            Assert.True(mfa.GetProperty("factorElsewhere").GetBoolean());
        }
    }

    [Theory]
    [InlineData(Where.Owner)]
    [InlineData(Where.OtherNative)]
    [InlineData(Where.Browser)]
    public async Task WithoutTheKindInAllowedFactorsNothingChanges(Where where)
    {
        await using LoginHost host = await StartAsync(
            identity: options =>
            {
                options.Mfa.Required = true;
                options.Mfa.AllowedFactors =
                    StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Passkey;
            },
            keys: options => options.AllowLoginSecondFactor = false
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        LoginClient client = where switch
        {
            Where.Owner => await host.ClientAsync(SessionProfile.Native),
            Where.OtherNative => await host.ClientAsync(
                SessionProfile.Native,
                "android"
            ),
            _ => await host.ClientAsync(SessionProfile.Browser),
        };

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        // As an account with no factor: a setup session, no hint.
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.True(
            IsSetup(value.GetProperty("session").GetProperty("restriction"))
        );
        client.Remember(value);
        JsonElement mfa = (await StateAsync(client)).GetProperty("mfa");
        Assert.True(mfa.GetProperty("setupRequired").GetBoolean());
        Assert.False(mfa.TryGetProperty("factorElsewhere", out _));
    }

    [Fact]
    public async Task ARememberedTotpGrantNeverReplacesTheRequiredKey()
    {
        AccessPeer peer = new() { Address = Inside };
        var provider = new DeviceKeyPolicyTests.FixedProvider(new MfaPolicy());
        await using LoginHost host = await RememberedFactorHttpTests.StartAsync(
            peer,
            more: services =>
            {
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.DeviceKey
                );
                services.Configure<SessionHttpOptions>(options =>
                    options.NativeClients = Clients()
                );
                services.AddTasselliDeviceKeys(options =>
                    options.Clients = ["ios"]
                );
                services.AddSingleton<IIdentityPolicyProvider>(provider);
            },
            identity: options =>
            {
                options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
                options.AllowRecoveryFactorReplacement = true;
            }
        );
        using ECDsa key = NewKey();
        string totp = await host.SeedFactorsAsync();
        await SeedKeyAsync(host, key);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        // A TOTP login that remembers the device, while TOTP is allowed.
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.True(prompt.GetProperty("rememberFactorOffered").GetBoolean());
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        JsonElement remembered = await LoginHost.ValueAsync(
            await client.PostAsync(
                client.Path("/second-factor/totp"),
                new
                {
                    continuation = prompt
                        .GetProperty("continuation")
                        .GetString(),
                    code = host.Code(totp),
                    requestId = InteractiveSessionService.NewRequestId(),
                    rememberFactor = true,
                }
            )
        );
        string secret = remembered
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        LoginClient skipping = await host.ClientAsync(SessionProfile.Native);
        skipping.Headers[RememberedFactorHttpTests.Header] = secret;
        JsonElement skipped = await LoginHost.ValueAsync(
            await skipping.LoginAsync()
        );
        Assert.Equal("signedIn", skipped.GetProperty("status").GetString());

        // The device key becomes the only allowed factor under required MFA:
        // the grant of another kind no longer stands in for it.
        provider.Policy = new()
        {
            Required = true,
            AllowedFactors = StrongAuthenticationMethods.DeviceKey,
            AllowRecoveryFactorReplacement = true,
        };
        LoginClient later = await host.ClientAsync(SessionProfile.Native);
        later.Headers[RememberedFactorHttpTests.Header] = secret;
        JsonElement asked = await LoginHost.ValueAsync(
            await later.LoginAsync()
        );

        Assert.Equal(
            "secondFactorRequired",
            asked.GetProperty("status").GetString()
        );
        // The TOTP the subject still holds is not allowed, so it is not
        // offered either: a TOTP completion would sign in without the key.
        Assert.Equal(
            ["deviceKey", "recovery"],
            Strings(asked.GetProperty("methods"))
        );
        Assert.Equal(
            1,
            await host.F.AuditCountAsync(
                "Authentication.RememberedFactorRejected"
            )
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.Equal(
            ["policy"],
            await context
                .Set<AuthenticationAuditAccessRecord>()
                .Where(detail => detail.Kind == "remembered-rejected")
                .Select(detail => detail.Reason!)
                .ToListAsync()
        );
    }

    [Fact]
    public async Task ARequiredKeyElsewhereWithoutSetupSessionsIsMfaSetupRequiredWithTheHint()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            identity: options =>
                options.Mfa.RestrictSetupRequiredSessions = false,
            peer: peer,
            outcome: AccessOutcome.RequireMultiFactor
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);

        foreach (
            LoginClient elsewhere in new[]
            {
                await host.ClientAsync(SessionProfile.Native, "android"),
                await host.ClientAsync(SessionProfile.Browser),
            }
        )
        {
            using HttpResponseMessage refused = await elsewhere.LoginAsync();
            JsonElement error = await LoginHost.ErrorAsync(
                refused,
                HttpStatusCode.Forbidden
            );
            Assert.Equal(
                "Authentication.MfaSetupRequired",
                error.GetProperty("code").GetString()
            );
            Assert.True(error.GetProperty("factorElsewhere").GetBoolean());
        }

        // Without a key anywhere it stays the plain refusal.
        await using LoginHost plain = await StartAsync(
            identity: options =>
                options.Mfa.RestrictSetupRequiredSessions = false,
            peer: peer,
            outcome: AccessOutcome.RequireMultiFactor
        );
        await plain.SeedAsync();
        LoginClient browser = await plain.ClientAsync(SessionProfile.Browser);
        using HttpResponseMessage bare = await browser.LoginAsync();
        JsonElement bareError = await LoginHost.ErrorAsync(
            bare,
            HttpStatusCode.Forbidden
        );
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            bareError.GetProperty("code").GetString()
        );
        Assert.False(bareError.TryGetProperty("factorElsewhere", out _));
    }

    [Fact]
    public async Task AStepUpPointThatNeedsAFactorSaysWhereTheKeyIs()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer: peer,
            outcome: null,
            rules:
            [
                new(
                    "step-mfa",
                    AccessPoint.StepUp,
                    AccessOutcome.RequireMultiFactor
                )
                {
                    Zone = ZoneCondition.OutsideZone,
                    ZoneId = "office",
                },
            ]
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        LoginClient ios = await host.ClientAsync(SessionProfile.Native);
        LoginClient android = await host.ClientAsync(
            SessionProfile.Native,
            "android"
        );
        ios.Remember(await LoginHost.ValueAsync(await ios.LoginAsync()));
        android.Remember(
            await LoginHost.ValueAsync(await android.LoginAsync())
        );
        await SeedKeyAsync(host, key);
        peer.Address = Outside;

        JsonElement elsewhere = await LoginHost.ErrorAsync(
            await android.PostAsync(
                Identity + "/step-up/totp/complete",
                new { challengeId = "x", code = "000000" }
            ),
            HttpStatusCode.Forbidden
        );
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            elsewhere.GetProperty("code").GetString()
        );
        Assert.True(elsewhere.GetProperty("factorElsewhere").GetBoolean());
        // The owner has a factor to give, so the point lets it go on to the
        // factor itself.
        JsonElement owner = await LoginHost.ErrorAsync(
            await ios.PostAsync(
                Identity + "/step-up/totp/complete",
                new { challengeId = "x", code = "000000" }
            ),
            HttpStatusCode.BadRequest
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            owner.GetProperty("code").GetString()
        );
    }

    [Fact]
    public async Task UnderAnAccessFactorRuleARecoveryCodeSignsInWhenTheKeyIsLost()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer: peer,
            outcome: AccessOutcome.RequireMultiFactor
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        await SeedRecoveryAsync(host);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.Equal(
            ["deviceKey", "recovery"],
            Strings(prompt.GetProperty("methods"))
        );
        JsonElement signed = await LoginHost.ValueAsync(
            await client.SecondFactorAsync(
                "recovery",
                prompt.GetProperty("continuation").GetString()!,
                Recovery,
                InteractiveSessionService.NewRequestId()
            )
        );
        client.Remember(signed);

        // The Recovery session the same code gives under required MFA: not
        // restricted, and able to replace the lost key.
        Assert.Equal("signedIn", signed.GetProperty("status").GetString());
        Assert.False(
            signed
                .GetProperty("session")
                .TryGetProperty("restriction", out JsonElement restriction)
                && restriction.ValueKind == JsonValueKind.Object
        );
        Assert.Equal("recovery", await AssuranceAsync(client));
        JsonElement replacing = await LoginHost.ValueAsync(
            await client.PostAsync(
                Identity + "/factors/device-keys/enrollment",
                new
                {
                    name = "New iPhone",
                    replaces = DeviceKeyHarness.KeyId(key),
                }
            )
        );
        Assert.True(replacing.TryGetProperty("challengeId", out _));
    }

    [Fact]
    public async Task ABlockedSubjectWhoseOnlyFactorIsAKeyIsToldOnlyAfterTheKeySigns()
    {
        await using LoginHost host = await StartAsync(
            identity: RequiredKey(options => options.Mfa.Required = true)
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        await SeedRecoveryAsync(host);
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "suspended");
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        string keyId = DeviceKeyHarness.KeyId(key);

        // The offer of an active subject with this key.
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.Equal(
            ["deviceKey", "recovery"],
            Strings(prompt.GetProperty("methods"))
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        JsonElement challenge = await BeginAsync(client, continuation, keyId);

        Assert.Equal(
            "Authentication.AccountBlocked",
            await CodeAsync(
                await CompleteAsync(client, continuation, challenge, key),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task ABlockedSubjectWithANamedKeyAndRecoveryCodesIsOfferedTheKeyAlone()
    {
        await using LoginHost host = await StartAsync(keys: options =>
            options.AllowLoginSecondFactor = true
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        await SeedRecoveryAsync(host);
        string keyId = DeviceKeyHarness.KeyId(key);

        string[] active = await OfferAsync(host, Where.Owner, keyId);
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "suspended");
        string[] blocked = await OfferAsync(host, Where.Owner, keyId);

        // MFA is not required: the key the device named, and nothing that
        // tells a password holder about the block before it signs.
        Assert.Equal(["deviceKey"], active);
        Assert.Equal(active, blocked);
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task ABlockedSubjectIsOfferedWhatAnActiveOneIsOrBlockedAtOnce(
        Source source,
        Where where,
        bool upgrade
    )
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartSourceAsync(
            source,
            upgrade,
            peer
        );
        using ECDsa key = NewKey();
        if (source == Source.Roles)
        {
            host.Facts.Principals[host.F.Subject] = new(
                host.F.Subject,
                ["staff"]
            );
        }
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        await SeedRecoveryAsync(host);
        string? named =
            where == Where.Browser ? null : DeviceKeyHarness.KeyId(key);

        string[] active = await OfferAsync(host, where, named);
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "suspended");
        string[] blocked = await OfferAsync(host, where, named);

        // A subject with no factor on this client is told at once, as it
        // would be signed in at once while active.
        Assert.Equal(
            active is ["signedIn"] ? ["Authentication.AccountBlocked"] : active,
            blocked
        );
    }

    [Fact]
    public async Task TheSessionLoginAsksTheOwnerForTheKeyAndTellsAnyOtherClientWhereItIs()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer: peer,
            outcome: AccessOutcome.RequireMultiFactor,
            map: MapProof
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);

        // A Primary proof minted on the owning client: the key was a factor
        // that login could have taken.
        LoginClient ios = await host.ClientAsync(SessionProfile.Native);
        JsonElement owner = await SessionErrorAsync(
            await SessionLoginAsync(ios),
            HttpStatusCode.Unauthorized
        );
        Assert.Equal(
            "Authentication.MfaLoginRequired",
            owner.GetProperty("code").GetString()
        );
        Assert.False(owner.TryGetProperty("factorElsewhere", out _));

        LoginClient android = await host.ClientAsync(
            SessionProfile.Native,
            "android"
        );
        JsonElement elsewhere = await SessionErrorAsync(
            await SessionLoginAsync(android),
            HttpStatusCode.Forbidden
        );
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            elsewhere.GetProperty("code").GetString()
        );
        Assert.True(elsewhere.GetProperty("factorElsewhere").GetBoolean());
    }

    [Fact]
    public async Task ATenantThatRequiresMfaAdmitsTheOwnerWithTheKeyAndTellsAnyOtherClient()
    {
        await using LoginHost host = await StartAsync(
            keys: options => options.AllowLoginSecondFactor = true,
            map: MapTenant
        );
        host.Facts.Tenants["strict"] = new("strict", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        using ECDsa key = NewKey();
        await host.SeedAsync();
        await SeedKeyAsync(host, key);
        string keyId = DeviceKeyHarness.KeyId(key);

        LoginClient ios = await host.ClientAsync(SessionProfile.Native);
        JsonElement prompt = await LoginHost.ValueAsync(
            await ios.LoginAsync(deviceKey: keyId)
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        JsonElement signed = await LoginHost.ValueAsync(
            await CompleteAsync(
                ios,
                continuation,
                await BeginAsync(ios, continuation, keyId),
                key
            )
        );
        ios.Remember(signed);
        using (
            HttpResponseMessage admitted = await ios.PostAsync(
                "/tenant/strict",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, admitted.StatusCode);
        }

        LoginClient android = await host.ClientAsync(
            SessionProfile.Native,
            "android"
        );
        android.Remember(
            await LoginHost.ValueAsync(await android.LoginAsync())
        );
        JsonElement refused = await SessionErrorAsync(
            await android.PostAsync("/tenant/strict", new { }),
            HttpStatusCode.Forbidden
        );
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            refused.GetProperty("code").GetString()
        );
        Assert.True(refused.GetProperty("factorElsewhere").GetBoolean());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AKeyOfAClientTheOptionNoLongerListsCountsNowhere(
        bool access
    )
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            identity: access
                ? null
                : RequiredKey(options => options.Mfa.Required = true),
            peer: access ? peer : null,
            outcome: access ? AccessOutcome.RequireMultiFactor : null
        );
        using ECDsa key = NewKey();
        await host.SeedAsync();
        // Enrolled while android was listed: nothing can sign with it now.
        await SeedKeyAsync(host, key, "android");
        LoginClient android = await host.ClientAsync(
            SessionProfile.Native,
            "android"
        );

        JsonElement value = await LoginHost.ValueAsync(
            await android.LoginAsync(deviceKey: DeviceKeyHarness.KeyId(key))
        );

        // An account with no factor here, never a key it cannot sign with.
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.True(
            IsSetup(value.GetProperty("session").GetProperty("restriction")),
            value.GetRawText()
        );
        if (!access)
        {
            // Nor a factor elsewhere: no client is sent to look for it.
            android.Remember(value);
            JsonElement mfa = (await StateAsync(android)).GetProperty("mfa");
            Assert.True(mfa.GetProperty("setupRequired").GetBoolean());
            Assert.False(mfa.TryGetProperty("factorElsewhere", out _));
        }
    }

    internal static Task<LoginHost> StartAsync(
        Action<TasselliIdentityOptions>? identity = null,
        Action<DeviceKeyOptions>? keys = null,
        Action<IServiceCollection>? more = null,
        AccessPeer? peer = null,
        AccessOutcome? outcome = null,
        ImmutableArray<AccessRule>? rules = null,
        Action<WebApplication>? map = null
    ) =>
        LoginHost.StartAsync(
            identity: options =>
            {
                options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
                options.Mfa.AllowedFactors |=
                    StrongAuthenticationMethods.DeviceKey;
                options.AllowRecoveryFactorReplacement = true;
                identity?.Invoke(options);
            },
            services: collection =>
            {
                collection.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.DeviceKey
                );
                collection.Configure<SessionHttpOptions>(options =>
                    options.NativeClients = Clients()
                );
                collection.AddTasselliDeviceKeys(options =>
                {
                    options.Clients = ["ios"];
                    keys?.Invoke(options);
                });
                more?.Invoke(collection);
                if (peer is not null)
                {
                    LoginAccessHttpTests.Access(peer, outcome, rules)(
                        collection
                    );
                }
            },
            map: map
        );

    internal static ECDsa NewKey() =>
        ECDsa.Create(ECCurve.NamedCurves.nistP256);

    internal static async Task SeedKeyAsync(
        LoginHost host,
        ECDsa key,
        string client = "ios"
    )
    {
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.True(
            await host.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        DeviceKeys =
                        [
                            .. account.DeviceKeys,
                            new(
                                DeviceKeyHarness.KeyId(key),
                                "iPhone",
                                DeviceKeyHarness.PublicKey(key),
                                "ES256",
                                client,
                                host.F.Clock.GetUtcNow()
                            ),
                        ],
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

    internal static async Task<JsonElement> BeginAsync(
        LoginClient client,
        string continuation,
        string keyId
    ) =>
        await LoginHost.ValueAsync(
            await client.PostAsync(
                client.Path("/second-factor/device-key"),
                new { continuation, keyId }
            )
        );

    internal static Task<HttpResponseMessage> CompleteAsync(
        LoginClient client,
        string continuation,
        JsonElement challenge,
        ECDsa key,
        bool remember = false
    ) =>
        client.PostAsync(
            client.Path("/second-factor/device-key/complete"),
            new
            {
                continuation,
                challengeId = challenge.GetProperty("challengeId").GetString(),
                signature = DeviceKeyHarness.Sign(
                    key,
                    Base64Url.DecodeFromChars(
                        challenge.GetProperty("message").GetString()!
                    )
                ),
                requestId = InteractiveSessionService.NewRequestId(),
                rememberFactor = remember,
            }
        );

    internal static async Task<string> CodeAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            return (await LoginHost.ErrorAsync(response, status))
                .GetProperty("code")
                .GetString()!;
        }
    }

    private static Task<LoginHost> StartSourceAsync(
        Source source,
        bool upgrade,
        AccessPeer peer
    )
    {
        Action<TasselliIdentityOptions>? identity = source switch
        {
            Source.Global => RequiredKey(options =>
                options.Mfa.Required = true
            ),
            Source.Roles => RequiredKey(options =>
                options.Mfa.RequiredRoles = ["staff"]
            ),
            _ => null,
        };
        Action<IServiceCollection>? more =
            source == Source.Provider
                ? services =>
                    services.AddSingleton<IIdentityPolicyProvider>(
                        new DeviceKeyPolicyTests.FixedProvider(
                            new MfaPolicy
                            {
                                Required = true,
                                AllowedFactors =
                                    StrongAuthenticationMethods.DeviceKey,
                                AllowRecoveryFactorReplacement = true,
                            }
                        )
                    )
                : null;
        bool access = source == Source.Access;
        return StartAsync(
            identity,
            options => options.AllowLoginSecondFactor = upgrade,
            more,
            access ? peer : null,
            access ? AccessOutcome.RequireMultiFactor : null
        );
    }

    // MFA is required and the key is the only kind that counts.
    private static Action<TasselliIdentityOptions> RequiredKey(
        Action<TasselliIdentityOptions> required
    ) =>
        options =>
        {
            required(options);
            options.Mfa.AllowedFactors = StrongAuthenticationMethods.DeviceKey;
        };

    // A password proof minted by a host route that names no access point,
    // for the session /login of the calling native client.
    private static void MapProof(WebApplication app) =>
        app.MapPost(
            "/fixture/proof",
            async (
                HttpContext http,
                SessionHttpTransport transport,
                PasswordCredentialService passwords
            ) =>
            {
                PasswordLoginResult result = await passwords.VerifyLoginAsync(
                    new(
                        LoginHostDefaults.Login,
                        PasswordFixture.Password,
                        transport.ReadClient(http, SessionProfile.Native)
                    )
                );
                return Results.Json(
                    new
                    {
                        isSuccess = true,
                        value = new { token = result.Proof!.Token },
                    }
                );
            }
        );

    // Tenant entry, answering the refusal's code and hint.
    private static void MapTenant(WebApplication app) =>
        app.MapPost("/tenant/{id}", async (HttpContext http, string id) =>
            {
                try
                {
                    await http.RequireTasselliTenantMfaAsync(id);
                    return Results.Ok();
                }
                catch (StrongAuthenticationException error)
                    when (error.ClientError is { } client)
                {
                    return Results.Json(
                        new
                        {
                            code = client.Code,
                            factorElsewhere = client
                                is MfaSetupRequiredError
                                {
                                    FactorElsewhere: true,
                                },
                        },
                        statusCode: ErrorHttpStatus.Resolve(client)
                    );
                }
            })
            .AcceptTasselliStepUp();

    private static async Task<HttpResponseMessage> SessionLoginAsync(
        LoginClient client
    )
    {
        string token;
        using (
            HttpResponseMessage minted = await client.PostAsync(
                "/fixture/proof",
                new { }
            )
        )
        {
            token = (await LoginHost.ValueAsync(minted))
                .GetProperty("token")
                .GetString()!;
        }
        return await client.PostAsync(
            "/auth/session/" + client.Profile + "/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = token,
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
    }

    // The error of a route that answers without the result envelope, or of
    // one that wraps it.
    private static async Task<JsonElement> SessionErrorAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        using (response)
        {
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(status == response.StatusCode, body);
            using var json = JsonDocument.Parse(body);
            JsonElement root = json.RootElement;
            return (
                root.TryGetProperty("error", out JsonElement error)
                && error.ValueKind == JsonValueKind.Object
                    ? error
                    : root
            ).Clone();
        }
    }

    private static NativeSessionClient[] Clients() =>
        [
            new(
                "ios",
                NativePlatform.Ios,
                "TEAM123456.com.example.ios",
                [],
                ["capacitor://localhost"]
            ),
            new(
                "android",
                NativePlatform.Android,
                "com.example.android",
                [string.Join(':', Enumerable.Repeat("11", 32))],
                ["https://localhost"]
            ),
        ];

    private static async Task SeedRecoveryAsync(LoginHost host)
    {
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.True(
            await host.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        RecoveryHashes = [AuthenticationRules.Hash(Recovery)],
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

    private static async Task<string> SeedTotpAsync(LoginHost host)
    {
        AuthenticationAccount account = await host.F.AccountAsync();
        string secret = Totp.CreateSecret();
        Assert.True(
            await host.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            secret,
                            0,
                            host.F.Clock.GetUtcNow()
                        ),
                        RecoveryHashes = [AuthenticationRules.Hash(Recovery)],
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
        return secret;
    }

    private static string[] MessageLines(JsonElement challenge) =>
        Encoding
            .ASCII.GetString(
                Base64Url.DecodeFromChars(
                    challenge.GetProperty("message").GetString()!
                )
            )[..^1]
            .Split('\n');

    private static async Task<JsonElement> StateAsync(LoginClient client) =>
        await LoginHost.ValueAsync(await client.SendAsync(Identity + "/state"));

    private static async Task<string> AssuranceAsync(LoginClient client) =>
        (await StateAsync(client))
            .GetProperty("session")
            .GetProperty("assurance")
            .GetString()!;

    // The methods a password login is asked for, signedIn when it needs
    // none, or the code of the error that ends it.
    private static async Task<string[]> OfferAsync(
        LoginHost host,
        Where where,
        string? named
    )
    {
        LoginClient client = where switch
        {
            Where.Owner => await host.ClientAsync(SessionProfile.Native),
            Where.OtherNative => await host.ClientAsync(
                SessionProfile.Native,
                "android"
            ),
            _ => await host.ClientAsync(SessionProfile.Browser),
        };
        using HttpResponseMessage response = await client.LoginAsync(
            deviceKey: named
        );
        if (!response.IsSuccessStatusCode)
        {
            return
            [
                (await LoginHost.ErrorAsync(response, HttpStatusCode.Forbidden))
                    .GetProperty("code")
                    .GetString()!,
            ];
        }
        JsonElement value = await LoginHost.ValueAsync(response);
        string status = value.GetProperty("status").GetString()!;
        return status == "secondFactorRequired"
            ? Strings(value.GetProperty("methods"))
            : [status];
    }

    private static string[] Strings(JsonElement array) =>
        [.. array.EnumerateArray().Select(item => item.GetString()!)];

    private static bool IsSetup(JsonElement restriction) =>
        restriction.ValueKind == JsonValueKind.Object
        && restriction.GetProperty("kind")
            is { ValueKind: JsonValueKind.Number or JsonValueKind.String } kind
        && (
            kind.ValueKind == JsonValueKind.Number
                ? kind.GetInt32() == (int)SessionRestrictionKind.SetupRequired
                : kind.GetString()
                    == nameof(SessionRestrictionKind.SetupRequired)
        );

    public enum Source
    {
        Global,
        Roles,
        Provider,
        Access,
    }

    public enum Where
    {
        Owner,
        OtherNative,
        Browser,
    }
}
