using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0006 over HTTP: the four routes, /state, GET /factors, the action
// challenge and the error mapping, on the native clients of the fixture.
public sealed partial class SessionHttpTests
{
    private const string DeviceKeys = Identity + "/factors/device-keys";
    private const string DeviceKeyStepUp = Identity + "/step-up/device-key";

    [Fact]
    public async Task ADeviceKeyEnrollsAndStepsUpOverHttp()
    {
        await using var host = new HttpFixture();
        await StartDeviceKeysAsync(host);
        using ECDsa key = NewDeviceKey();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement before = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            0,
            before.GetProperty("factors").GetProperty("deviceKeys").GetInt32()
        );
        Assert.Equal(
            ["primary"],
            Strings(before.GetProperty("stepUp").GetProperty("methods"))
        );
        Assert.False(
            before.GetProperty("mfa").TryGetProperty("factorElsewhere", out _)
        );

        JsonElement begin = await ValueAsync(
            await caller.SendAsync(
                DeviceKeys + "/enrollment",
                new { name = "iPhone" }
            )
        );
        Assert.Equal(
            ["challengeId", "message", "expiresAt"],
            begin.EnumerateObject().Select(value => value.Name)
        );
        string[] lines = MessageLines(begin);
        Assert.Equal("tasselli-device-key/1", lines[0]);
        Assert.Equal(["purpose:enroll", "client:ios", "key:-"], lines[1..4]);
        Assert.StartsWith("binding:", lines[4], StringComparison.Ordinal);
        Assert.Equal(9, lines.Length);

        JsonElement done = await ValueAsync(
            await caller.SendAsync(
                DeviceKeys + "/enrollment/complete",
                new
                {
                    challengeId = begin.GetProperty("challengeId").GetString(),
                    publicKey = DeviceKeyHarness.PublicKey(key),
                    signature = DeviceKeyHarness.Sign(key, MessageOf(begin)),
                }
            )
        );
        string keyId = DeviceKeyHarness.KeyId(key);
        Assert.Equal(keyId, done.GetProperty("keyId").GetString());
        Assert.False(done.TryGetProperty("recoveryCodes", out _));
        Assert.False(done.GetProperty("signInAgainForMfa").GetBoolean());

        JsonElement factors = await ValueAsync(
            await caller.SendAsync(Identity + "/factors")
        );
        JsonElement listed = Assert.Single(factors.EnumerateArray());
        Assert.Equal(
            [
                "id",
                "name",
                "method",
                "createdAt",
                "lastUsedAt",
                "clientId",
                "attestation",
            ],
            listed.EnumerateObject().Select(value => value.Name)
        );
        Assert.Equal(keyId, listed.GetProperty("id").GetString());
        Assert.Equal("deviceKey", listed.GetProperty("method").GetString());
        Assert.Equal("ios", listed.GetProperty("clientId").GetString());
        Assert.Equal(
            JsonValueKind.Null,
            listed.GetProperty("attestation").ValueKind
        );

        JsonElement after = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            1,
            after.GetProperty("factors").GetProperty("deviceKeys").GetInt32()
        );
        JsonElement stepUp = after.GetProperty("stepUp");
        Assert.Equal(
            "multiFactor",
            stepUp.GetProperty("assurance").GetString()
        );
        Assert.Equal(["deviceKey"], Strings(stepUp.GetProperty("methods")));

        // With a key, management needs MultiFactor.
        using HttpResponseMessage unproven = await caller.DeleteAsync(
            Identity + "/factors/" + Uri.EscapeDataString(keyId)
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            await EnvelopeAsync(unproven, HttpStatusCode.Unauthorized)
        );

        host.State.Base.Clock.Advance();
        JsonElement challenge = await ValueAsync(
            await caller.SendAsync(DeviceKeyStepUp, new { keyId })
        );
        Assert.Equal(
            ["challengeId", "message", "expiresAt"],
            challenge.EnumerateObject().Select(value => value.Name)
        );
        Assert.Equal(
            ["purpose:step-up", "client:ios"],
            MessageLines(challenge)[1..3]
        );
        Assert.Equal("key:" + keyId, MessageLines(challenge)[3]);
        JsonElement proof = await ValueAsync(
            await caller.SendAsync(
                DeviceKeyStepUp + "/complete",
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                    signature = DeviceKeyHarness.Sign(
                        key,
                        MessageOf(challenge)
                    ),
                }
            )
        );
        Assert.Equal("multiFactor", proof.GetProperty("assurance").GetString());
        using (
            HttpResponseMessage removed = await caller.DeleteAsync(
                Identity + "/factors/" + Uri.EscapeDataString(keyId),
                (StepUpHeader, proof.GetProperty("proof").GetString()!)
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }
        Assert.Equal(
            0,
            (
                await ValueAsync(await caller.SendAsync(Identity + "/factors"))
            ).GetArrayLength()
        );
    }

    [Fact]
    public async Task AFailedSignatureAndAReplayedChallengeAreInvalidProofs()
    {
        await using var host = new HttpFixture();
        await StartDeviceKeysAsync(host);
        using ECDsa key = NewDeviceKey();
        using ECDsa other = NewDeviceKey();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await EnrollDeviceKeyAsync(caller, key);
        host.State.Base.Clock.Advance();

        JsonElement challenge = await ValueAsync(
            await caller.SendAsync(
                DeviceKeyStepUp,
                new { keyId = DeviceKeyHarness.KeyId(key) }
            )
        );
        string id = challenge.GetProperty("challengeId").GetString()!;
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    DeviceKeyStepUp + "/complete",
                    new
                    {
                        challengeId = id,
                        signature = DeviceKeyHarness.Sign(
                            other,
                            MessageOf(challenge)
                        ),
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    DeviceKeyStepUp + "/complete",
                    new { challengeId = id, signature = "AAAA" }
                ),
                HttpStatusCode.BadRequest
            )
        );
        await ValueAsync(
            await caller.SendAsync(
                DeviceKeyStepUp + "/complete",
                new
                {
                    challengeId = id,
                    signature = DeviceKeyHarness.Sign(
                        key,
                        MessageOf(challenge)
                    ),
                }
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    DeviceKeyStepUp + "/complete",
                    new
                    {
                        challengeId = id,
                        signature = DeviceKeyHarness.Sign(
                            key,
                            MessageOf(challenge)
                        ),
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task TheRoutesNeedASessionOfAListedNativeClient()
    {
        await using var host = new HttpFixture();
        await StartDeviceKeysAsync(host);
        string[] paths =
        [
            DeviceKeys + "/enrollment",
            DeviceKeys + "/enrollment/complete",
            DeviceKeyStepUp,
            DeviceKeyStepUp + "/complete",
        ];
        foreach (
            Caller caller in new[]
            {
                await Caller.LoginAsync(host, SessionProfile.Browser),
                // A native client the option does not list.
                await Caller.LoginAsync(host, SessionProfile.Native, "android"),
            }
        )
        {
            foreach (string path in paths)
            {
                // The answer comes before the body is read, so an empty
                // object is no 400.
                Assert.Equal(
                    "Authentication.MethodUnavailable",
                    await EnvelopeAsync(
                        await caller.SendAsync(path, new { }),
                        HttpStatusCode.Forbidden
                    )
                );
            }
        }
    }

    [Fact]
    public async Task ABodyOverFourKilobytesIsRefused()
    {
        await using var host = new HttpFixture();
        await StartDeviceKeysAsync(host);
        using ECDsa key = NewDeviceKey();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        const int cap = 4 * 1024;
        const string named = """{"name":"iPhone"}""";

        // A valid body padded with whitespace: only the cap refuses it, and
        // the same body at the cap goes on.
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.SendAsync(
                    DeviceKeys + "/enrollment",
                    Padded(named, cap + 1)
                ),
                HttpStatusCode.BadRequest
            )
        );
        JsonElement begin = await ValueAsync(
            await caller.SendAsync(
                DeviceKeys + "/enrollment",
                Padded(named, cap)
            )
        );

        // The completion also carries the largest attestation evidence:
        // 4 KB and its base64 length, one byte more refused before the
        // challenge is touched.
        int completion =
            cap + (new DeviceKeyOptions().MaximumAttestationBytes + 2) / 3 * 4;
        string complete = JsonSerializer.Serialize(
            new
            {
                challengeId = begin.GetProperty("challengeId").GetString(),
                publicKey = DeviceKeyHarness.PublicKey(key),
                signature = DeviceKeyHarness.Sign(key, MessageOf(begin)),
            }
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.SendAsync(
                    DeviceKeys + "/enrollment/complete",
                    Padded(complete, completion + 1)
                ),
                HttpStatusCode.BadRequest
            )
        );
        JsonElement done = await ValueAsync(
            await caller.SendAsync(
                DeviceKeys + "/enrollment/complete",
                Padded(complete, completion)
            )
        );
        caller.AdoptRaised(done);
        string keyed = JsonSerializer.Serialize(
            new { keyId = done.GetProperty("keyId").GetString() }
        );
        host.State.Base.Clock.Advance();

        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.SendAsync(DeviceKeyStepUp, Padded(keyed, cap + 1)),
                HttpStatusCode.BadRequest
            )
        );
        JsonElement challenge = await ValueAsync(
            await caller.SendAsync(DeviceKeyStepUp, Padded(keyed, cap))
        );
        Assert.True(challenge.TryGetProperty("challengeId", out _));
    }

    [Fact]
    public async Task AKeyCountsOnItsOwningClientAndNoBrowserAnswerListsIt()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartDeviceProjectsAsync(host, projects);
        using ECDsa key = NewDeviceKey();
        Guid id = projects.Add("Billing API");
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        Caller android = await Caller.LoginAsync(
            host,
            SessionProfile.Native,
            "android"
        );
        Caller ios = await Caller.LoginAsync(host, SessionProfile.Native);
        await SeedDeviceKeyAsync(host, key, "ios");

        // The key is listed everywhere, and counted only on its own client.
        foreach (Caller other in new[] { browser, android })
        {
            JsonElement state = await ValueAsync(
                await other.SendAsync(Identity + "/state")
            );
            Assert.Equal(
                1,
                state
                    .GetProperty("factors")
                    .GetProperty("deviceKeys")
                    .GetInt32()
            );
            Assert.Equal(
                "primary",
                state.GetProperty("stepUp").GetProperty("assurance").GetString()
            );
            Assert.Equal(
                ["primary"],
                Strings(state.GetProperty("stepUp").GetProperty("methods"))
            );
            JsonElement factor = Assert.Single(
                (
                    await ValueAsync(
                        await other.SendAsync(Identity + "/factors")
                    )
                ).EnumerateArray()
            );
            Assert.Equal("deviceKey", factor.GetProperty("method").GetString());
        }

        // An action that asks MultiFactor: the only factor is elsewhere.
        string path = "/projects/" + id + "/delete";
        foreach (Caller other in new[] { browser, android })
        {
            using HttpResponseMessage refused = await other.SendAsync(
                path,
                new { }
            );
            string body = await refused.Content.ReadAsStringAsync();
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            using var json = JsonDocument.Parse(body);
            JsonElement error = json.RootElement.GetProperty("error");
            Assert.Equal(
                "Authentication.MfaSetupRequired",
                error.GetProperty("code").GetString()
            );
            Assert.True(error.GetProperty("factorElsewhere").GetBoolean());
        }

        // A TOTP factor gives the browser a challenge with its own method
        // only.
        await SeedTotpAsync(host);
        JsonElement challenge = await ChallengeAsync(
            await browser.SendAsync(path, new { })
        );
        Assert.Equal(["totp"], Strings(challenge.GetProperty("methods")));
        Assert.DoesNotContain(
            "deviceKey",
            challenge.GetRawText(),
            StringComparison.Ordinal
        );
        JsonElement state2 = await ValueAsync(
            await browser.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            ["totp"],
            Strings(state2.GetProperty("stepUp").GetProperty("methods"))
        );

        // The native client of the key is offered it, first of the methods.
        JsonElement owned = await ChallengeAsync(
            await ios.SendAsync(path, new { })
        );
        Assert.Equal(
            ["deviceKey", "totp"],
            Strings(owned.GetProperty("methods"))
        );
        JsonElement iosState = await ValueAsync(
            await ios.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            "multiFactor",
            iosState.GetProperty("stepUp").GetProperty("assurance").GetString()
        );
        Assert.Equal(
            ["deviceKey", "totp"],
            Strings(iosState.GetProperty("stepUp").GetProperty("methods"))
        );
    }

    [Fact]
    public async Task StateSaysWhereTheFactorIsOnlyOnAClientWithoutIt()
    {
        await using var host = new HttpFixture();
        await StartDeviceKeysAsync(host, identity: options =>
        {
            options.Mfa.Required = true;
            options.Mfa.AllowedFactors = StrongAuthenticationMethods.DeviceKey;
            options.AllowRecoverySessions = true;
            options.AllowRecoveryFactorReplacement = true;
        });
        using ECDsa key = NewDeviceKey();
        Caller ios = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller android = await Caller.LoginAsync(
            host,
            SessionProfile.Native,
            "android"
        );
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        await SeedDeviceKeyAsync(host, key, "ios");

        JsonElement owner = (
            await ValueAsync(await ios.SendAsync(Identity + "/state"))
        ).GetProperty("mfa");
        Assert.True(owner.GetProperty("required").GetBoolean());
        Assert.False(owner.GetProperty("setupRequired").GetBoolean());
        Assert.False(owner.TryGetProperty("factorElsewhere", out _));
        foreach (Caller elsewhere in new[] { android, browser })
        {
            JsonElement mfa = (
                await ValueAsync(await elsewhere.SendAsync(Identity + "/state"))
            ).GetProperty("mfa");
            Assert.True(mfa.GetProperty("setupRequired").GetBoolean());
            Assert.True(mfa.GetProperty("factorElsewhere").GetBoolean());
        }
    }

    [Fact]
    public async Task AnActionConfirmedWithADeviceKeyRunsOnce()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartDeviceProjectsAsync(host, projects);
        using ECDsa key = NewDeviceKey();
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string keyId = await EnrollDeviceKeyAsync(caller, key);
        string path = "/projects/" + id + "/delete";

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { })
        );
        Assert.Equal(["deviceKey"], Strings(challenge.GetProperty("methods")));
        string actionId = challenge.GetProperty("challengeId").GetString()!;

        // A challenge that is not this subject's open one is 409.
        host.State.Base.Clock.Advance();
        Assert.Equal(
            "Authentication.ActionChallengeExpired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    DeviceKeyStepUp,
                    new
                    {
                        keyId,
                        actionChallengeId = ActionTickets.Selector(
                            Guid.NewGuid()
                        ),
                    }
                ),
                HttpStatusCode.Conflict
            )
        );

        // A proof for no action is not a confirmation, and it is not spent.
        string unbound = await DeviceKeyProofAsync(caller, key, keyId);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new { challengeId = actionId, phrase = "billing api" },
                    (StepUpHeader, unbound)
                ),
                HttpStatusCode.BadRequest
            )
        );
        JsonElement codes = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, unbound)
            )
        );
        Assert.Equal(10, codes.GetProperty("codes").GetArrayLength());

        // The proof of this action's message is its ticket.
        host.State.Base.Clock.Advance();
        string bound = await DeviceKeyProofAsync(caller, key, keyId, actionId);
        string ticket = await TicketAsync(
            caller,
            challenge,
            "billing api",
            (StepUpHeader, bound)
        );
        // A bound proof is no proof anywhere else, and is spent by the ticket.
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { },
                    (StepUpHeader, bound)
                ),
                HttpStatusCode.BadRequest
            )
        );
        using (
            HttpResponseMessage done = await caller.SendAsync(
                path,
                new { },
                (TicketHeader, ticket)
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        }
        Assert.Equal(1, projects.Effects);
        Assert.Equal(
            1,
            await ActionStore(host)
                .EventsAsync("Authentication.ActionTicketConsumed")
        );
    }

    [Fact]
    public async Task ABoundProofOfAnotherActionIsRefused()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartDeviceProjectsAsync(host, projects);
        using ECDsa key = NewDeviceKey();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string keyId = await EnrollDeviceKeyAsync(caller, key);
        JsonElement first = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + projects.Add("Billing API") + "/delete",
                new { }
            )
        );
        JsonElement second = await ChallengeAsync(
            await caller.SendAsync(
                "/projects/" + projects.Add("Other API") + "/delete",
                new { }
            )
        );

        host.State.Base.Clock.Advance();
        string proof = await DeviceKeyProofAsync(
            caller,
            key,
            keyId,
            first.GetProperty("challengeId").GetString()
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = second
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase = "other api",
                    },
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        // Still unspent for its own challenge.
        Assert.NotEmpty(
            await TicketAsync(
                caller,
                first,
                "billing api",
                (StepUpHeader, proof)
            )
        );
    }

    [Fact]
    public async Task AttestationFailuresAnswerTheirStatus()
    {
        await using var host = new HttpFixture();
        var verifier = new AttestationVerifier();
        await StartDeviceKeysAsync(
            host,
            keys: options =>
                options.Attestation = DeviceKeyAttestationMode.Required,
            more: services =>
                services.AddSingleton<IDeviceKeyAttestationVerifier>(verifier)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        async Task<HttpResponseMessage> CompleteAsync(object? attestation)
        {
            using ECDsa key = NewDeviceKey();
            JsonElement begin = await ValueAsync(
                await caller.SendAsync(
                    DeviceKeys + "/enrollment",
                    new { name = "iPhone" }
                )
            );
            return await caller.SendAsync(
                DeviceKeys + "/enrollment/complete",
                new
                {
                    challengeId = begin.GetProperty("challengeId").GetString(),
                    publicKey = DeviceKeyHarness.PublicKey(key),
                    signature = DeviceKeyHarness.Sign(key, MessageOf(begin)),
                    attestation,
                }
            );
        }

        // Required: no evidence is a refusal.
        Assert.Equal(
            "Authentication.AttestationRejected",
            await EnvelopeAsync(
                await CompleteAsync(null),
                HttpStatusCode.BadRequest
            )
        );
        // Not base64url.
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await CompleteAsync(
                    new { format = "android-key", data = "not base64!" }
                ),
                HttpStatusCode.BadRequest
            )
        );
        var evidence = new
        {
            format = "android-key",
            data = Base64Url.EncodeToString("evidence"u8),
        };
        verifier.Accept = false;
        Assert.Equal(
            "Authentication.AttestationRejected",
            await EnvelopeAsync(
                await CompleteAsync(evidence),
                HttpStatusCode.BadRequest
            )
        );
        verifier.Throw = true;
        Assert.Equal(
            "Authentication.AttestationUnavailable",
            await EnvelopeAsync(
                await CompleteAsync(evidence),
                HttpStatusCode.ServiceUnavailable
            )
        );
        verifier.Throw = false;
        verifier.Accept = true;
        JsonElement enrolled = await ValueAsync(await CompleteAsync(evidence));
        Assert.Equal(
            "hardware.strongbox",
            (await ValueAsync(await caller.SendAsync(Identity + "/factors")))[0]
                .GetProperty("attestation")
                .GetString()
        );
        Assert.NotNull(enrolled.GetProperty("keyId").GetString());
    }

    [Fact]
    public async Task AFirstKeyThatCannotIssueRecoveryCodesIsAConflict()
    {
        await using var host = new HttpFixture();
        var provider = new DeviceKeyPolicyTests.FixedProvider(
            new MfaPolicy
            {
                Required = true,
                AllowedFactors = StrongAuthenticationMethods.DeviceKey,
                AllowRecoverySessions = true,
                AllowRecoveryFactorReplacement = false,
            }
        );
        await StartDeviceKeysAsync(host, more: services =>
            services.AddSingleton<IIdentityPolicyProvider>(provider)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "Authentication.RecoveryUnavailable",
            await EnvelopeAsync(
                await caller.SendAsync(
                    DeviceKeys + "/enrollment",
                    new { name = "iPhone" }
                ),
                HttpStatusCode.Conflict
            )
        );
    }

    [Fact]
    public async Task ARequiredFirstKeyIssuesRecoveryCodesInItsCompletion()
    {
        await using var host = new HttpFixture();
        await StartDeviceKeysAsync(host, identity: options =>
        {
            options.Mfa.Required = true;
            options.Mfa.AllowedFactors = StrongAuthenticationMethods.DeviceKey;
            options.AllowRecoverySessions = true;
            options.AllowRecoveryFactorReplacement = true;
        });
        using ECDsa key = NewDeviceKey();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement begin = await ValueAsync(
            await caller.SendAsync(
                DeviceKeys + "/enrollment",
                new { name = "iPhone" }
            )
        );

        JsonElement done = await ValueAsync(
            await caller.SendAsync(
                DeviceKeys + "/enrollment/complete",
                new
                {
                    challengeId = begin.GetProperty("challengeId").GetString(),
                    publicKey = DeviceKeyHarness.PublicKey(key),
                    signature = DeviceKeyHarness.Sign(key, MessageOf(begin)),
                }
            )
        );

        Assert.Equal(10, done.GetProperty("recoveryCodes").GetArrayLength());
    }

    [Fact]
    public async Task TheRoutesDeclareTheirRequirementsAndAreMappedOnlyWhenRegistered()
    {
        await using (var host = new HttpFixture())
        {
            await StartIdentityAsync(host, Admitted(host));
            Assert.DoesNotContain(IdentityRoutes(host), route =>
                route.RoutePattern.RawText!.Contains(
                    "device-key",
                    StringComparison.Ordinal
                )
            );
        }

        await using (var host = new HttpFixture())
        {
            await StartDeviceKeysAsync(host);
            RouteEndpoint[] routes =
            [
                .. IdentityRoutes(host)
                    .Where(route =>
                        route.RoutePattern.RawText!.Contains(
                            "device-key",
                            StringComparison.Ordinal
                        )
                    ),
            ];
            Assert.Equal(
                [
                    "POST /auth/identity/factors/device-keys/enrollment",
                    "POST /auth/identity/factors/device-keys/enrollment/complete",
                    "POST /auth/identity/step-up/device-key",
                    "POST /auth/identity/step-up/device-key/complete",
                ],
                routes.Select(Describe).Order(StringComparer.Ordinal)
            );
            Assert.All(routes, route =>
            {
                Assert.NotNull(
                    route.Metadata.GetMetadata<TasselliDenialMetadata>()
                );
                Assert.NotNull(
                    route.Metadata.GetMetadata<IAllowRestrictedSessionMetadata>()
                );
            });
            // Enrollment accepts a step-up proof; the step-up routes do not.
            Assert.Equal(
                [
                    "/auth/identity/factors/device-keys/enrollment",
                    "/auth/identity/factors/device-keys/enrollment/complete",
                ],
                routes
                    .Where(route =>
                        route.Metadata.GetMetadata<TasselliAssuranceMetadata>()
                            is not null
                    )
                    .Select(route => route.RoutePattern.RawText!)
                    .Order(StringComparer.Ordinal)
            );
        }
    }

    [Fact]
    public async Task ImpersonationIsRefusedOnEveryDeviceKeyRoute()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            more: DeviceKeyServices
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        foreach (
            (string path, string action) in new[]
            {
                (
                    DeviceKeys + "/enrollment",
                    ImpersonationActions.FactorManagement
                ),
                (
                    DeviceKeys + "/enrollment/complete",
                    ImpersonationActions.FactorManagement
                ),
                (DeviceKeyStepUp, ImpersonationActions.StepUp),
                (DeviceKeyStepUp + "/complete", ImpersonationActions.StepUp),
            }
        )
        {
            Assert.Equal(
                (HttpStatusCode.Conflict, action),
                await RefusalAsync(await caller.SendAsync(path, new { }))
            );
        }
    }

    [Fact]
    public async Task ImpersonationStartSaysWhereTheStaffKeyIs()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            configure: options =>
            {
                options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
                options.Mfa.Required = true;
                options.Mfa.RestrictSetupRequiredSessions = false;
                options.Mfa.AllowedFactors =
                    StrongAuthenticationMethods.DeviceKey;
                options.AllowRecoveryFactorReplacement = true;
            },
            more: DeviceKeyServices
        );
        using ECDsa key = NewDeviceKey();
        Caller android = await Caller.LoginAsync(
            host,
            SessionProfile.Native,
            "android"
        );
        // A TOTP the policy no longer counts gives the MultiFactor proof the
        // start asks for, and the key, which counts, is on another client.
        await SeedDeviceKeyAsync(host, key, "ios");
        string secret = await SeedTotpAsync(host);
        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(android, host, secret);

        using HttpResponseMessage refused = await android.SendAsync(
            Impersonation + android.Path,
            Start("user-2"),
            (StepUpHeader, proof)
        );

        string body = await refused.Content.ReadAsStringAsync();
        Assert.True(refused.StatusCode == HttpStatusCode.Forbidden, body);
        using var json = JsonDocument.Parse(body);
        JsonElement error = json.RootElement.GetProperty("error");
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            error.GetProperty("code").GetString()
        );
        Assert.True(error.GetProperty("factorElsewhere").GetBoolean());
    }

    private static Task StartDeviceKeysAsync(
        HttpFixture host,
        Action<DeviceKeyOptions>? keys = null,
        Action<TasselliIdentityOptions>? identity = null,
        Action<IServiceCollection>? more = null
    ) =>
        StartIdentityAsync(
            host,
            Admitted(host),
            DeviceKeyIdentity(identity),
            more: services =>
            {
                DeviceKeyServices(services, keys);
                more?.Invoke(services);
            }
        );

    private static Task StartDeviceProjectsAsync(
        HttpFixture host,
        Projects projects,
        Action<DeviceKeyOptions>? keys = null
    ) =>
        StartProjectsAsync(
            host,
            projects,
            more: services => DeviceKeyServices(services, keys),
            identity: DeviceKeyIdentity(null)
        );

    // A host that offers the key as a step-up method and lets an account
    // with no factor enroll one.
    private static Action<TasselliIdentityOptions> DeviceKeyIdentity(
        Action<TasselliIdentityOptions>? more
    ) =>
        options =>
        {
            options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
            options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
            more?.Invoke(options);
        };

    private static void DeviceKeyServices(IServiceCollection services) =>
        DeviceKeyServices(services, null);

    private static void DeviceKeyServices(
        IServiceCollection services,
        Action<DeviceKeyOptions>? keys
    )
    {
        services.Configure<StrongAuthenticationOptions>(options =>
            options.Methods |= StrongAuthenticationMethods.DeviceKey
        );
        services.AddTasselliDeviceKeys(options =>
        {
            options.Clients = ["ios"];
            keys?.Invoke(options);
        });
    }

    private static ECDsa NewDeviceKey() =>
        ECDsa.Create(ECCurve.NamedCurves.nistP256);

    // An ASCII JSON object padded with spaces to exactly bytes.
    private static RawJson Padded(string json, int bytes) =>
        new(json[..^1] + new string(' ', bytes - json.Length) + "}");

    private static byte[] MessageOf(JsonElement challenge) =>
        Base64Url.DecodeFromChars(
            challenge.GetProperty("message").GetString()!
        );

    private static string[] MessageLines(JsonElement challenge) =>
        Encoding.ASCII.GetString(MessageOf(challenge))[..^1].Split('\n');

    private static async Task<string> EnrollDeviceKeyAsync(
        Caller caller,
        ECDsa key
    )
    {
        JsonElement begin = await ValueAsync(
            await caller.SendAsync(
                DeviceKeys + "/enrollment",
                new { name = "iPhone" }
            )
        );
        JsonElement done = await ValueAsync(
            await caller.SendAsync(
                DeviceKeys + "/enrollment/complete",
                new
                {
                    challengeId = begin.GetProperty("challengeId").GetString(),
                    publicKey = DeviceKeyHarness.PublicKey(key),
                    signature = DeviceKeyHarness.Sign(key, MessageOf(begin)),
                }
            )
        );
        caller.AdoptRaised(done);
        return done.GetProperty("keyId").GetString()!;
    }

    // The proof of a step-up with the key, for an action when it is named.
    private static async Task<string> DeviceKeyProofAsync(
        Caller caller,
        ECDsa key,
        string keyId,
        string? actionChallengeId = null
    )
    {
        JsonElement challenge = await ValueAsync(
            await caller.SendAsync(
                DeviceKeyStepUp,
                new { keyId, actionChallengeId }
            )
        );
        JsonElement proof = await ValueAsync(
            await caller.SendAsync(
                DeviceKeyStepUp + "/complete",
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                    signature = DeviceKeyHarness.Sign(
                        key,
                        MessageOf(challenge)
                    ),
                }
            )
        );
        return proof.GetProperty("proof").GetString()!;
    }

    // A key written straight to the account, as if enrolled from client.
    private static async Task SeedDeviceKeyAsync(
        HttpFixture host,
        ECDsa key,
        string client
    )
    {
        StrongAuthenticationTests.AuthenticationFixture state = host.State.Base;
        AuthenticationAccount account = await state.Store.ReadAsync(
            state.Subject,
            default
        ) ?? AuthenticationRules.Empty(state.Subject);
        Assert.True(
            await state.Store.TryCommitAsync(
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
                                state.Clock.GetUtcNow()
                            ),
                        ],
                    },
                    account.Version,
                    null,
                    state.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
    }

    private static async Task<string> SeedTotpAsync(HttpFixture host)
    {
        string secret = Totp.CreateSecret();
        StrongAuthenticationTests.AuthenticationFixture state = host.State.Base;
        AuthenticationAccount account = await state.Store.ReadAsync(
            state.Subject,
            default
        ) ?? AuthenticationRules.Empty(state.Subject);
        Assert.True(
            await state.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            secret,
                            0,
                            state.Clock.GetUtcNow()
                        ),
                    },
                    account.Version,
                    null,
                    state.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        return secret;
    }

    private sealed class AttestationVerifier : IDeviceKeyAttestationVerifier
    {
        public bool Accept { get; set; } = true;
        public bool Throw { get; set; }

        public ValueTask<DeviceKeyAttestationOutcome> VerifyAsync(
            DeviceKeyAttestationRequest request,
            CancellationToken cancellationToken
        ) =>
            Throw
                ? throw new InvalidOperationException("The verifier is down.")
                : ValueTask.FromResult(
                    new DeviceKeyAttestationOutcome(
                        Accept,
                        "hardware.strongbox"
                    )
                );
    }
}
