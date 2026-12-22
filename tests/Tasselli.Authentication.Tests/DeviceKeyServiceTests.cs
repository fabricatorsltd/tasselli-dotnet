using System.Buffers.Text;
using System.Security.Cryptography;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// RFC 0006: device key enrollment and step-up over the SQLite store.
public sealed class DeviceKeyServiceTests
{
    [Fact]
    public async Task ASubjectWithNoFactorEnrollsAKeyFromAFreshPrimarySession()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();

        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyEnrollmentAsync("iPhone");
        string[] lines = DeviceKeyHarness.Lines(challenge);
        Assert.Equal("tasselli-device-key/1", lines[0]);
        Assert.Equal("purpose:enroll", lines[1]);
        Assert.Equal("client:ios", lines[2]);
        Assert.Equal("key:-", lines[3]);
        Assert.Equal(
            "binding:"
                + AuthenticationRules.Hash(
                    "device-key-binding:protected-login-intent"
                ),
            lines[4]
        );
        Assert.Equal("challenge:" + challenge.ChallengeId, lines[5]);
        Assert.Equal(43, challenge.ChallengeId.Length);
        Assert.Equal(
            "expires:"
                + h.F.Clock.GetUtcNow()
                    .AddMinutes(5)
                    .UtcDateTime.ToString(
                        "yyyy-MM-dd'T'HH:mm:ss'Z'",
                        System.Globalization.CultureInfo.InvariantCulture
                    ),
            lines[6]
        );
        Assert.Equal("action:-", lines[7]);
        Assert.Equal("confirmation:-", lines[8]);
        Assert.Equal(h.F.Clock.GetUtcNow().AddMinutes(5), challenge.ExpiresAt);

        DeviceKeyEnrolled enrolled =
            await h.Service.CompleteDeviceKeyEnrollmentAsync(
                challenge.ChallengeId,
                DeviceKeyHarness.PublicKey(key),
                DeviceKeyHarness.Sign(key, challenge)
            );

        Assert.Equal(DeviceKeyHarness.KeyId(key), enrolled.KeyId);
        Assert.Empty(enrolled.RecoveryCodes);
        AuthenticationAccount account = await h.AccountAsync();
        DeviceKeyCredential stored = Assert.Single(account.DeviceKeys);
        Assert.Equal(enrolled.KeyId, stored.Id);
        Assert.Equal("iPhone", stored.Name);
        Assert.Equal("ES256", stored.Algorithm);
        Assert.Equal("ios", stored.ClientId);
        Assert.Equal(DeviceKeyHarness.PublicKey(key), stored.PublicKey);
        Assert.Equal(h.F.Clock.GetUtcNow(), stored.CreatedAt);
        Assert.Null(stored.LastUsedAt);
        Assert.Null(stored.Attestation);
        Assert.Equal(1, account.CredentialVersion);
        Assert.Contains(
            "Authentication.DeviceKeyEnrolled",
            await h.AuditAsync()
        );
        SecurityEvent enrolledEvent = Assert.Single(h.Events);
        Assert.Equal(SecurityEventKind.FactorEnrolled, enrolledEvent.Kind);
        Assert.Equal(
            StrongAuthenticationMethods.DeviceKey,
            enrolledEvent.Method
        );
        Assert.False(enrolledEvent.RecoveryReplacement);

        AuthenticationFactor listed = Assert.Single(
            await h.Service.ListFactorsAsync()
        );
        Assert.Equal(StrongAuthenticationMethods.DeviceKey, listed.Method);
        Assert.Equal(enrolled.KeyId, listed.Id);
        Assert.Equal("ios", listed.ClientId);
        Assert.Null(listed.Attestation);
    }

    [Fact]
    public async Task TheEnrollmentLimitIsPerSubjectAndCountsAdmittedBegins()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();

        await h.Service.BeginDeviceKeyEnrollmentAsync("iPhone");
        ActionLimitKey acquired = Assert.Single(h.Limiter.Acquired);
        Assert.Equal("device-key.enroll.subject", acquired.Name);
        Assert.Equal(
            AuthenticationRules.SubjectKey(h.F.Subject),
            acquired.Partition
        );
        Assert.Equal(TimeSpan.FromHours(1), acquired.Window);
        Assert.Equal(10, acquired.Max);

        h.Limiter.Full = true;
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
            );
        Assert.Equal("Authentication.AttemptsExceeded", error.Code);
        Assert.Equal(42, error.RetryAfterSeconds);
        Assert.Equal(
            429,
            Tasselli.Kernel.AspNetCore.ErrorHttpStatus.Resolve(
                error.ClientError!
            )
        );

        // A refusal before the limit asks for nothing.
        h.Limiter.Full = false;
        h.Limiter.Acquired.Clear();
        h.F.Authority.Actor = h.F.Authority.Actor with { ClientId = null };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
        );
        Assert.Empty(h.Limiter.Acquired);
    }

    [Fact]
    public async Task OnlyASessionOfAListedNativeClientEnrolls()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();

        foreach (string? client in new string?[] { null, "web", "Ios", "" })
        {
            h.F.Authority.Actor = h.F.Authority.Actor with
            {
                ClientId = client,
            };
            Assert.Equal(
                "Authentication.MethodUnavailable",
                await h.CodeAsync(() =>
                    h.Service.BeginDeviceKeyEnrollmentAsync("Phone")
                )
            );
        }
        h.F.Authority.Actor = h.F.Authority.Actor with { ClientId = "android" };
        await h.Service.BeginDeviceKeyEnrollmentAsync("Pixel");

        // Without the registration, or with the method off in the policy.
        h.Service = h.Create(h.F.Authority, null);
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("Phone")
            )
        );
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync("anything")
            )
        );
        h.Build();
        h.F.Authority.Policy = h.F.Authority.Policy with
        {
            Methods =
                StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery,
        };
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("Phone")
            )
        );
        Assert.Null(await h.F.Store.ReadAsync(h.F.Subject, default));
    }

    [Fact]
    public async Task ABadSignatureSpendsAnAttemptAndAnotherKeyCannotSignForTheChallenge()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        using ECDsa other = h.NewKey();
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyEnrollmentAsync("iPhone");

        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.PublicKey(key),
                    DeviceKeyHarness.Sign(other, challenge)
                )
            )
        );
        // A signature over another message, and a DER that is not strict.
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.PublicKey(key),
                    DeviceKeyHarness.Sign(key, [1, 2, 3])
                )
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.PublicKey(key),
                    Base64Url.EncodeToString(new byte[8])
                )
            )
        );
        Assert.Null(await h.F.Store.ReadAsync(h.F.Subject, default));

        // The budget of the challenge is five attempts, spent by the failures.
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.PublicKey(key),
                    DeviceKeyHarness.Sign(other, challenge)
                )
            )
        );
        await h.Service.CompleteDeviceKeyEnrollmentAsync(
            challenge.ChallengeId,
            DeviceKeyHarness.PublicKey(key),
            DeviceKeyHarness.Sign(key, challenge)
        );
        Assert.Single((await h.AccountAsync()).DeviceKeys);
    }

    [Fact]
    public async Task AMalformedKeyIsInvalidInputAndSpendsNothing()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyEnrollmentAsync("iPhone");
        string signature = DeviceKeyHarness.Sign(key, challenge);

        foreach (
            string bad in new[]
            {
                "",
                "AAAA",
                DeviceKeyHarness.PublicKey(key) + "=",
                Base64Url.EncodeToString(new byte[91]),
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await h.CodeAsync(() =>
                    h.Service.CompleteDeviceKeyEnrollmentAsync(
                        challenge.ChallengeId,
                        bad,
                        signature
                    )
                )
            );
        }
        // The challenge is still whole.
        await h.Service.CompleteDeviceKeyEnrollmentAsync(
            challenge.ChallengeId,
            DeviceKeyHarness.PublicKey(key),
            signature
        );
    }

    [Fact]
    public async Task AChallengeIsUsedOnceExpiresAndBelongsToItsSessionAndClient()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        DeviceKeyChallenge used = await h.Service.BeginDeviceKeyEnrollmentAsync(
            "iPhone"
        );
        await h.Service.CompleteDeviceKeyEnrollmentAsync(
            used.ChallengeId,
            DeviceKeyHarness.PublicKey(key),
            DeviceKeyHarness.Sign(key, used)
        );
        h.Elevate();
        using ECDsa second = h.NewKey();

        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    used.ChallengeId,
                    DeviceKeyHarness.PublicKey(second),
                    DeviceKeyHarness.Sign(second, used)
                )
            )
        );

        DeviceKeyChallenge late = await h.Service.BeginDeviceKeyEnrollmentAsync(
            "iPad"
        );
        h.F.Clock.Advance(TimeSpan.FromMinutes(5));
        h.F.Authority.Actor = h.F.Authority.Actor with
        {
            AuthenticatedAt = h.F.Clock.GetUtcNow(),
        };
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    late.ChallengeId,
                    DeviceKeyHarness.PublicKey(second),
                    DeviceKeyHarness.Sign(second, late)
                )
            )
        );

        DeviceKeyChallenge bound =
            await h.Service.BeginDeviceKeyEnrollmentAsync("iPad");
        AuthenticationActor actor = h.F.Authority.Actor;
        h.F.Authority.Actor = actor with { SessionBinding = "another-binding" };
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    bound.ChallengeId,
                    DeviceKeyHarness.PublicKey(second),
                    DeviceKeyHarness.Sign(second, bound)
                )
            )
        );
        h.F.Authority.Actor = actor with { ClientId = "android" };
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    bound.ChallengeId,
                    DeviceKeyHarness.PublicKey(second),
                    DeviceKeyHarness.Sign(second, bound)
                )
            )
        );
    }

    [Fact]
    public async Task EnrollmentNeedsAFreshAuthenticationAndMultiFactorOnceAKeyExists()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        h.F.Authority.Actor = h.F.Authority.Actor with
        {
            AuthenticatedAt = h.F.Clock.GetUtcNow().AddMinutes(-11),
        };
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
            )
        );
        h.F.Authority.Actor = h.F.Authority.Actor with
        {
            AuthenticatedAt = h.F.Clock.GetUtcNow().AddMinutes(-10),
        };
        await h.EnrollAsync(key);

        // The key counts for factor management: a password thief no longer
        // enrolls a second factor under the bootstrap rule.
        using ECDsa second = h.NewKey();
        Assert.Equal(
            "Authentication.StepUpRequired",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPad")
            )
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            await h.CodeAsync(() =>
                h.Service.BeginTotpEnrollmentAsync("Authenticator")
            )
        );
        h.Elevate();
        await h.EnrollAsync(second, "iPad");
        Assert.Equal(2, (await h.AccountAsync()).DeviceKeys.Length);
    }

    [Fact]
    public async Task TheBootstrapNeedsDeviceKeyAmongTheAllowedFactors()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        // Without the policy evaluator the allowed factors are unknown.
        h.Policies = null;
        h.Build();
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
            )
        );
        var identity = new TasselliIdentityOptions();
        h.Policies = DeviceKeyPolicyTests.Evaluator(h.F, identity);
        h.Build();
        using ECDsa key = h.NewKey();

        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
            )
        );
        Assert.Empty(h.Limiter.Acquired);

        identity.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
        h.Policies = DeviceKeyPolicyTests.Evaluator(h.F, identity);
        h.Build();
        await h.EnrollAsync(key);

        // Outside the bootstrap, AllowedFactors does not gate the route.
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.Totp;
        h.Policies = DeviceKeyPolicyTests.Evaluator(h.F, identity);
        h.Build();
        h.Elevate();
        using ECDsa second = h.NewKey();
        await h.EnrollAsync(second, "iPad");
    }

    [Fact]
    public async Task ReplacesRemovesTheNamedKeyOfTheSameClientInTheSameCommit()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.MaximumPerSubject = 2
        );
        await h.InitializeAsync();
        using ECDsa old = h.NewKey();
        using ECDsa other = h.NewKey();
        using ECDsa fresh = h.NewKey();
        await h.SeedAsync(
            h.Credential(old),
            h.Credential(other, "android", "Pixel")
        );
        h.Elevate();

        foreach (
            string bad in new[] { "unknown", DeviceKeyHarness.KeyId(other) }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await h.CodeAsync(() =>
                    h.Service.BeginDeviceKeyEnrollmentAsync("iPhone", bad)
                )
            );
        }
        // At the cap a plain enrollment is refused and a replacement is not.
        Assert.Equal(
            "Authentication.FactorLimit",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
            )
        );
        AuthenticationAccount before = await h.AccountAsync();

        await h.EnrollAsync(fresh, "iPhone 16", DeviceKeyHarness.KeyId(old));

        AuthenticationAccount after = await h.AccountAsync();
        Assert.Equal(
            new[]
            {
                DeviceKeyHarness.KeyId(other),
                DeviceKeyHarness.KeyId(fresh),
            }.Order(StringComparer.Ordinal),
            after.DeviceKeys.Select(key => key.Id).Order(StringComparer.Ordinal)
        );
        Assert.Equal(before.CredentialVersion + 1, after.CredentialVersion);
        Assert.Equal(
            [SecurityEventKind.FactorEnrolled, SecurityEventKind.FactorRemoved],
            h.Events.Select(item => item.Kind)
        );
        Assert.All(h.Events, item =>
            Assert.Equal(StrongAuthenticationMethods.DeviceKey, item.Method)
        );
    }

    [Fact]
    public async Task TheCapIsCheckedAgainAtCompletionAndTheSameKeyEnrollsOnce()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.MaximumPerSubject = 1
        );
        await h.InitializeAsync();
        using ECDsa first = h.NewKey();
        using ECDsa second = h.NewKey();
        DeviceKeyChallenge a = await h.Service.BeginDeviceKeyEnrollmentAsync(
            "iPhone"
        );
        DeviceKeyChallenge b = await h.Service.BeginDeviceKeyEnrollmentAsync(
            "iPad"
        );

        await h.Service.CompleteDeviceKeyEnrollmentAsync(
            a.ChallengeId,
            DeviceKeyHarness.PublicKey(first),
            DeviceKeyHarness.Sign(first, a)
        );
        h.Elevate();
        // The account moved since b began: its credential version differs,
        // and the proof is refused as it is for any factor.
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    b.ChallengeId,
                    DeviceKeyHarness.PublicKey(second),
                    DeviceKeyHarness.Sign(second, b)
                )
            )
        );
        Assert.Single((await h.AccountAsync()).DeviceKeys);

        h.Options.MaximumPerSubject = 2;
        h.Build();
        Assert.Equal(
            "Authentication.FactorAlreadyExists",
            await h.CodeAsync(() => h.EnrollAsync(first, "Again"))
        );
    }

    [Fact]
    public async Task TheCapIsRecheckedOnTheFreshReadOfACompletionThatRetries()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.MaximumPerSubject = 1
        );
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        using ECDsa winner = h.NewKey();
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyEnrollmentAsync("iPhone");
        // Another completion commits first, between the read and the commit,
        // without moving the credential version the challenge holds.
        var store = new RacingStore(h.F.Store, async () =>
            Assert.True(
                await h.F.Store.TryCommitAsync(
                    new(
                        AuthenticationRules.Empty(h.F.Subject) with
                        {
                            DeviceKeys = [h.Credential(winner)],
                        },
                        -1,
                        null,
                        h.F.Clock.GetUtcNow(),
                        1,
                        "Test.Raced"
                    ),
                    default
                )
            )
        );
        StrongAuthenticationService service = h.Create(
            h.F.Authority,
            new DeviceKeySupport(
                h.Options,
                h.Attestation,
                h.Actions,
                h.Limiter,
                null
            ),
            store
        );

        Assert.Equal(
            "Authentication.FactorLimit",
            await h.CodeAsync(() =>
                service.CompleteDeviceKeyEnrollmentAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.PublicKey(key),
                    DeviceKeyHarness.Sign(key, challenge)
                )
            )
        );
        Assert.Equal(
            DeviceKeyHarness.KeyId(winner),
            Assert.Single((await h.AccountAsync()).DeviceKeys).Id
        );
    }

    [Fact]
    public async Task ARemovalAndARenameAreVersionedAndKeepTheOtherFactors()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.EnrollAsync(key);
        h.Elevate();
        string id = DeviceKeyHarness.KeyId(key);
        long version = (await h.AccountAsync()).CredentialVersion;

        await h.Service.RenameFactorAsync(id, "Work phone");
        Assert.Equal(
            "Work phone",
            Assert.Single((await h.AccountAsync()).DeviceKeys).Name
        );
        Assert.Equal(version, (await h.AccountAsync()).CredentialVersion);

        Assert.Equal(
            "Authentication.FactorRequired",
            await h.CodeAsync(() => h.Service.RemoveFactorAsync(id))
        );
        h.F.Authority.Policy = h.F.Authority.Policy with
        {
            RequireEnrolledFactor = false,
        };
        await h.Service.RemoveFactorAsync(id);

        AuthenticationAccount account = await h.AccountAsync();
        Assert.Empty(account.DeviceKeys);
        Assert.Equal(version + 1, account.CredentialVersion);
        Assert.Contains("Authentication.FactorRemoved", await h.AuditAsync());
        Assert.Equal(
            StrongAuthenticationMethods.DeviceKey,
            h.Events.Last().Method
        );
        Assert.Equal(SecurityEventKind.FactorRemoved, h.Events.Last().Kind);
        Assert.Equal(
            "Authentication.FactorUnavailable",
            await h.CodeAsync(() => h.Service.RemoveFactorAsync(id))
        );
    }

    [Fact]
    public async Task TheLastFactorKeptIsADeviceKeyOnlyWhenItsKindIsAllowed()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.SeedAsync(h.Credential(key));
        AuthenticationAccount account = await h.AccountAsync();
        Assert.True(
            await h.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Phone",
                            "secret",
                            0,
                            h.F.Clock.GetUtcNow()
                        ),
                    },
                    account.Version,
                    null,
                    h.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        h.Elevate();
        h.Policies = DeviceKeyPolicyTests.Evaluator(
            h.F,
            new TasselliIdentityOptions()
        );
        h.Build();

        Assert.Equal(
            "Authentication.FactorRequired",
            await h.CodeAsync(() => h.Service.RemoveFactorAsync("totp"))
        );
        h.Policies = null;
        h.Build();
        Assert.Equal(
            "Authentication.FactorRequired",
            await h.CodeAsync(() => h.Service.RemoveFactorAsync("totp"))
        );

        var identity = new TasselliIdentityOptions();
        identity.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
        h.Policies = DeviceKeyPolicyTests.Evaluator(h.F, identity);
        h.Build();
        await h.Service.RemoveFactorAsync("totp");
        Assert.Null((await h.AccountAsync()).Totp);
    }

    [Fact]
    public async Task AKeyOfAClientTheOptionNoLongerListsLeavesTheBootstrapOpen()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.Clients = [DeviceKeyHarness.Client]
        );
        await h.InitializeAsync();
        using ECDsa delisted = h.NewKey();
        using ECDsa key = h.NewKey();
        await h.SeedAsync(h.Credential(delisted, "android", "Pixel"));

        // Nothing can sign with the android key: the subject has no factor,
        // so a fresh Primary session enrolls one.
        await h.EnrollAsync(key);

        Assert.Equal(2, (await h.AccountAsync()).DeviceKeys.Length);
    }

    [Fact]
    public async Task AKeyOfAClientTheOptionNoLongerListsIsNeverTheLastFactorKept()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.Clients = [DeviceKeyHarness.Client]
        );
        await h.InitializeAsync();
        using ECDsa delisted = h.NewKey();
        await h.SeedAsync(h.Credential(delisted, "android", "Pixel"));
        AuthenticationAccount account = await h.AccountAsync();
        Assert.True(
            await h.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Phone",
                            "secret",
                            0,
                            h.F.Clock.GetUtcNow()
                        ),
                    },
                    account.Version,
                    null,
                    h.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        h.Elevate();

        Assert.Equal(
            "Authentication.FactorRequired",
            await h.CodeAsync(() => h.Service.RemoveFactorAsync("totp"))
        );

        // Listed again, the same key is kept as the last factor.
        h.Options.Clients = [DeviceKeyHarness.Client, "android"];
        h.Build();
        await h.Service.RemoveFactorAsync("totp");
        Assert.Null((await h.AccountAsync()).Totp);
    }

    [Fact]
    public async Task AKeyBumpsTheSecurityVersionOnlyUnderRevokeAll()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        h.F.Authority.Policy = h.F.Authority.Policy with
        {
            SessionEffect = FactorChangeSessionEffect.RevokeAll,
        };
        using ECDsa key = h.NewKey();
        await h.EnrollAsync(key);
        AuthenticationAccount account = await h.AccountAsync();
        Assert.Equal(1, account.SecurityVersion);
        Assert.Equal(1, account.CredentialVersion);
        Assert.Empty(account.Completions);
    }

    [Fact]
    public async Task ARecoveryActorSwapsTheKeyAndEndsTheOtherSessions()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa old = h.NewKey();
        using ECDsa fresh = h.NewKey();
        await h.SeedAsync(h.Credential(old));
        h.F.Authority.Policy = h.F.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
        };
        h.F.Authority.Actor = h.F.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.Recovery,
            SessionId = Guid.NewGuid(),
        };

        await h.EnrollAsync(fresh, "iPhone 16", DeviceKeyHarness.KeyId(old));

        Assert.Contains(
            "Authentication.RecoveryDeviceKeyEnrolled",
            await h.AuditAsync()
        );
        Assert.All(h.Events, item => Assert.True(item.RecoveryReplacement));
        Assert.Equal(
            DeviceKeyHarness.KeyId(fresh),
            Assert.Single((await h.AccountAsync()).DeviceKeys).Id
        );
    }

    [Fact]
    public async Task EvidenceIsRefusedOptionalOrRequiredByTheMode()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        var evidence = new DeviceKeyAttestationEvidence(
            "android-key",
            new byte[] { 1, 2, 3 }
        );

        // None: evidence is refused, so a client never believes it was
        // checked; the verifier is not asked.
        Assert.Equal(
            "Authentication.InvalidInput",
            await h.CodeAsync(() => h.EnrollAsync(key, attestation: evidence))
        );
        Assert.Empty(h.Attestation.Calls);
        await h.EnrollAsync(key);
        Assert.Null(
            Assert.Single((await h.AccountAsync()).DeviceKeys).Attestation
        );
    }

    [Fact]
    public async Task OptionalAttestationVerifiesEvidenceWhenPresent()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.Attestation = DeviceKeyAttestationMode.Optional
        );
        await h.InitializeAsync();
        using ECDsa none = h.NewKey();
        using ECDsa key = h.NewKey();
        await h.EnrollAsync(none);
        Assert.Empty(h.Attestation.Calls);
        h.Elevate();

        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyEnrollmentAsync("Pixel");
        await h.Service.CompleteDeviceKeyEnrollmentAsync(
            challenge.ChallengeId,
            DeviceKeyHarness.PublicKey(key),
            DeviceKeyHarness.Sign(key, challenge),
            new("android-key", new byte[] { 1, 2, 3 })
        );

        (
            string Client,
            byte[] PublicKey,
            byte[] Message,
            string Format,
            byte[] Evidence
        ) = Assert.Single(h.Attestation.Calls);
        Assert.Equal("ios", Client);
        Assert.Equal(key.ExportSubjectPublicKeyInfo(), PublicKey);
        Assert.Equal(DeviceKeyHarness.Message(challenge), Message);
        Assert.Equal("android-key", Format);
        Assert.Equal(new byte[] { 1, 2, 3 }, Evidence);
        DeviceKeyCredential stored = (await h.AccountAsync()).DeviceKeys.Single(
            value => value.Id == DeviceKeyHarness.KeyId(key)
        );
        Assert.Equal("android-key", stored.Attestation!.Format);
        Assert.Equal("hardware.strongbox", stored.Attestation.Verdict);
        Assert.Equal(h.F.Clock.GetUtcNow(), stored.Attestation.VerifiedAt);
        Assert.Equal(
            "hardware.strongbox",
            (await h.Service.ListFactorsAsync())
                .Single(value => value.Id == stored.Id)
                .Attestation
        );
    }

    [Fact]
    public async Task RequiredAttestationRefusesMissingRejectedAndUnavailableEvidence()
    {
        await using var h = new DeviceKeyHarness(options =>
            options.Attestation = DeviceKeyAttestationMode.Required
        );
        h.AttestationTimeout = TimeSpan.FromMilliseconds(100);
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        var evidence = new DeviceKeyAttestationEvidence(
            "apple-app-attest",
            "\t"u8.ToArray()
        );

        Assert.Equal(
            "Authentication.AttestationRejected",
            await h.CodeAsync(() => h.EnrollAsync(key))
        );
        Assert.Empty(h.Attestation.Calls);

        h.Attestation.Behavior = _ =>
            Task.FromResult(new DeviceKeyVerdict(false, ""));
        Assert.Equal(
            "Authentication.AttestationRejected",
            await h.CodeAsync(() => h.EnrollAsync(key, attestation: evidence))
        );

        // A verifier that fails or runs over its budget fails closed, and an
        // invalid verdict is a verifier failure.
        foreach (
            Func<
                CancellationToken,
                Task<DeviceKeyVerdict>
            > behavior in new Func<CancellationToken, Task<DeviceKeyVerdict>>[]
            {
                _ =>
                    throw new InvalidOperationException("The service is down."),
                async token =>
                {
                    await Task.Delay(TimeSpan.FromSeconds(30), token);
                    return new DeviceKeyVerdict(true, "late");
                },
                _ => Task.FromResult(new DeviceKeyVerdict(true, "Not Valid")),
                _ => Task.FromResult(new DeviceKeyVerdict(true, "")),
                _ =>
                    Task.FromResult(
                        new DeviceKeyVerdict(true, new string('a', 65))
                    ),
            }
        )
        {
            h.Attestation.Behavior = behavior;
            Assert.Equal(
                "Authentication.AttestationUnavailable",
                await h.CodeAsync(() =>
                    h.EnrollAsync(key, attestation: evidence)
                )
            );
        }
        Assert.Null(await h.F.Store.ReadAsync(h.F.Subject, default));

        h.Attestation.Behavior = _ =>
            Task.FromResult(new DeviceKeyVerdict(true, "device.ok"));
        await h.EnrollAsync(key, attestation: evidence);
        Assert.Equal(
            "device.ok",
            Assert
                .Single((await h.AccountAsync()).DeviceKeys)
                .Attestation!.Verdict
        );
    }

    [Fact]
    public async Task EvidenceThatDoesNotFitTheBoundsIsInvalidInput()
    {
        await using var h = new DeviceKeyHarness(options =>
        {
            options.Attestation = DeviceKeyAttestationMode.Optional;
            options.MaximumAttestationBytes = 1024;
        });
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();

        foreach (
            DeviceKeyAttestationEvidence bad in new DeviceKeyAttestationEvidence[]
            {
                new("android-key", new byte[1025]),
                new("android-key", Array.Empty<byte>()),
                new("Android", new byte[] { 1 }),
                new("", new byte[] { 1 }),
                new(new string('a', 33), new byte[] { 1 }),
                new("a_b", new byte[] { 1 }),
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await h.CodeAsync(() => h.EnrollAsync(key, attestation: bad))
            );
        }
        await h.EnrollAsync(
            key,
            attestation: new("android-key", new byte[1024])
        );
    }

    // With approvals the same key is the browser's login factor too, so the
    // codes are what is left when the phone is lost.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARequiredMfaSubjectWhoseOnlyFactorIsTheKeyGetsRecoveryCodesOnce(
        bool approvals
    )
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        var identity = new TasselliIdentityOptions();
        identity.Mfa.Required = true;
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.DeviceKey;
        if (approvals)
        {
            identity.Mfa.AllowedFactors |=
                StrongAuthenticationMethods.DeviceKeyApproval;
        }
        identity.AllowRecoveryFactorReplacement = true;
        h.Policies = DeviceKeyPolicyTests.Evaluator(
            h.F,
            identity,
            approvals: approvals
        );
        h.Build();
        using ECDsa key = h.NewKey();

        DeviceKeyEnrolled enrolled = await h.EnrollAsync(key);

        Assert.Equal(10, enrolled.RecoveryCodes.Length);
        Assert.Equal(
            enrolled.RecoveryCodes.Select(AuthenticationRules.Hash).Order(),
            (await h.AccountAsync()).RecoveryHashes.Order()
        );
        string[] audit = await h.AuditAsync();
        Assert.Contains("Authentication.DeviceKeyEnrolled", audit);
        Assert.Contains("Authentication.RecoveryRegenerated", audit);
        Assert.Equal(
            [
                SecurityEventKind.FactorEnrolled,
                SecurityEventKind.RecoveryCodesRegenerated,
            ],
            h.Events.Select(item => item.Kind)
        );

        // A second key does not issue codes, and neither does a subject that
        // already has them.
        h.Elevate();
        using ECDsa second = h.NewKey();
        Assert.Empty((await h.EnrollAsync(second, "iPad")).RecoveryCodes);
        Assert.Equal(
            enrolled.RecoveryCodes.Select(AuthenticationRules.Hash).Order(),
            (await h.AccountAsync()).RecoveryHashes.Order()
        );
    }

    [Fact]
    public async Task AKeepsExistingRecoveryCodesAtTheFirstEnrollment()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        var identity = new TasselliIdentityOptions();
        identity.Mfa.Required = true;
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.DeviceKey;
        identity.AllowRecoveryFactorReplacement = true;
        h.Policies = DeviceKeyPolicyTests.Evaluator(h.F, identity);
        h.Build();
        AuthenticationAccount account = AuthenticationRules.Empty(h.F.Subject);
        Assert.True(
            await h.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        RecoveryHashes = [AuthenticationRules.Hash("kept")],
                    },
                    -1,
                    null,
                    h.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        using ECDsa key = h.NewKey();

        Assert.Empty((await h.EnrollAsync(key)).RecoveryCodes);

        Assert.Equal(
            new[] { AuthenticationRules.Hash("kept") },
            (await h.AccountAsync()).RecoveryHashes.ToArray()
        );
        Assert.DoesNotContain(
            "Authentication.RecoveryRegenerated",
            await h.AuditAsync()
        );
    }

    [Fact]
    public async Task NoCodesAreIssuedWhenMfaIsNotRequiredOrAnotherAllowedFactorExists()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        var identity = new TasselliIdentityOptions();
        identity.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
        h.Policies = DeviceKeyPolicyTests.Evaluator(h.F, identity);
        h.Build();
        using ECDsa key = h.NewKey();
        Assert.Empty((await h.EnrollAsync(key)).RecoveryCodes);
        Assert.Empty((await h.AccountAsync()).RecoveryHashes);

        // Required MFA, and TOTP is an allowed factor the subject holds.
        await using var other = new DeviceKeyHarness();
        await other.InitializeAsync();
        var required = new TasselliIdentityOptions();
        required.Mfa.Required = true;
        required.Mfa.AllowedFactors =
            StrongAuthenticationMethods.DeviceKey
            | StrongAuthenticationMethods.Totp;
        required.AllowRecoveryFactorReplacement = true;
        other.Policies = DeviceKeyPolicyTests.Evaluator(other.F, required);
        other.Build();
        await other.F.EnrollTotpAsync();
        other.Elevate();
        using ECDsa second = other.NewKey();
        Assert.Empty((await other.EnrollAsync(second)).RecoveryCodes);
        Assert.Empty((await other.AccountAsync()).RecoveryHashes);
    }

    [Fact]
    public async Task ARequiredMfaKeyWithRecoveryOffAnswersRecoveryUnavailableAndWritesNothing()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        var provider = new DeviceKeyPolicyTests.FixedProvider(
            new MfaPolicy
            {
                Required = true,
                AllowedFactors = StrongAuthenticationMethods.DeviceKey,
                AllowRecoverySessions = true,
                AllowRecoveryFactorReplacement = false,
            }
        );
        h.Policies = DeviceKeyPolicyTests.Evaluator(
            h.F,
            new TasselliIdentityOptions(),
            provider
        );
        h.Build();
        using ECDsa key = h.NewKey();

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
            );

        Assert.Equal("Authentication.RecoveryUnavailable", error.Code);
        Assert.Empty(h.Limiter.Acquired);
        Assert.Null(await h.F.Store.ReadAsync(h.F.Subject, default));
        provider.Policy = provider.Policy with
        {
            AllowRecoverySessions = false,
            AllowRecoveryFactorReplacement = true,
        };
        h.Policies = DeviceKeyPolicyTests.Evaluator(
            h.F,
            new TasselliIdentityOptions(),
            provider
        );
        h.Build();
        Assert.Equal(
            "Authentication.RecoveryUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
            )
        );
    }

    [Fact]
    public async Task ACompletionThatRetriesReturnsTheCodesOfTheCommitThatWon()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        var identity = new TasselliIdentityOptions();
        identity.Mfa.Required = true;
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.DeviceKey;
        identity.AllowRecoveryFactorReplacement = true;
        using ECDsa key = h.NewKey();
        h.Policies = DeviceKeyPolicyTests.Evaluator(h.F, identity);
        h.Build();
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyEnrollmentAsync("iPhone");
        // A concurrent write that moves only the account version.
        var store = new RacingStore(h.F.Store, async () =>
            Assert.True(
                await h.F.Store.TryCommitAsync(
                    new(
                        AuthenticationRules.Empty(h.F.Subject),
                        -1,
                        null,
                        h.F.Clock.GetUtcNow(),
                        1,
                        "Test.Raced"
                    ),
                    default
                )
            )
        );
        StrongAuthenticationService service = h.Create(
            h.F.Authority,
            new DeviceKeySupport(
                h.Options,
                h.Attestation,
                h.Actions,
                h.Limiter,
                h.Policies
            ),
            store
        );

        DeviceKeyEnrolled enrolled =
            await service.CompleteDeviceKeyEnrollmentAsync(
                challenge.ChallengeId,
                DeviceKeyHarness.PublicKey(key),
                DeviceKeyHarness.Sign(key, challenge)
            );

        Assert.Equal(2, store.Commits);
        Assert.Equal(10, enrolled.RecoveryCodes.Length);
        Assert.Equal(
            enrolled.RecoveryCodes.Select(AuthenticationRules.Hash).Order(),
            (await h.AccountAsync()).RecoveryHashes.Order()
        );
        Assert.Equal(
            1,
            (await h.AuditAsync()).Count(code =>
                code == "Authentication.RecoveryRegenerated"
            )
        );
    }

    [Fact]
    public async Task AKeySignsAStepUpThatMintsAMultiFactorProofOnce()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.EnrollAsync(key);
        string id = DeviceKeyHarness.KeyId(key);
        h.F.Clock.Advance(TimeSpan.FromMinutes(1));
        h.F.Authority.Actor = h.F.Authority.Actor with
        {
            AuthenticatedAt = h.F.Clock.GetUtcNow(),
        };

        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyStepUpAsync(id);
        string[] lines = DeviceKeyHarness.Lines(challenge);
        Assert.Equal("purpose:step-up", lines[1]);
        Assert.Equal("client:ios", lines[2]);
        Assert.Equal("key:" + id, lines[3]);
        Assert.Equal("action:-", lines[7]);
        Assert.Equal("confirmation:-", lines[8]);
        Assert.Equal(h.F.Clock.GetUtcNow().AddMinutes(3), challenge.ExpiresAt);
        // A begin changes nothing on the account.
        long version = (await h.AccountAsync()).Version;

        AuthenticationTicket ticket =
            await h.Service.CompleteDeviceKeyStepUpAsync(
                challenge.ChallengeId,
                DeviceKeyHarness.Sign(key, challenge)
            );

        Assert.Equal(AuthenticationAssurance.MultiFactor, ticket.Assurance);
        Assert.Equal(version + 1, (await h.AccountAsync()).Version);
        Assert.Equal(
            h.F.Clock.GetUtcNow(),
            Assert.Single((await h.AccountAsync()).DeviceKeys).LastUsedAt
        );
        VerifiedAuthentication proof = await h.Service.RedeemAsync(
            ticket.Token,
            h.F.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(StrongAuthenticationMethods.DeviceKey, proof.Method);
        Assert.Equal(AuthenticationAssurance.MultiFactor, proof.Assurance);
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.RedeemAsync(
                    ticket.Token,
                    h.F.Subject,
                    AuthenticationPurpose.StepUp
                )
            )
        );
        // The challenge is spent too.
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyStepUpAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.Sign(key, challenge)
                )
            )
        );
    }

    [Fact]
    public async Task AStepUpNamesAKeyOfTheSessionsClientOnly()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa ios = h.NewKey();
        using ECDsa android = h.NewKey();
        await h.SeedAsync(
            h.Credential(ios),
            h.Credential(android, "android", "Pixel")
        );

        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(
                    DeviceKeyHarness.KeyId(android)
                )
            )
        );
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync("unknown")
            )
        );
        await h.Service.BeginDeviceKeyStepUpAsync(DeviceKeyHarness.KeyId(ios));

        // The session of the other client signs with its own key, never with
        // the first client's, and cannot finish the first client's challenge.
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyStepUpAsync(
                DeviceKeyHarness.KeyId(ios)
            );
        h.F.Authority.Actor = h.F.Authority.Actor with { ClientId = "android" };
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyStepUpAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.Sign(ios, challenge)
                )
            )
        );
        h.F.Authority.Actor = h.F.Authority.Actor with { ClientId = null };
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(DeviceKeyHarness.KeyId(ios))
            )
        );
    }

    [Fact]
    public async Task AStepUpRefusesABadSignatureAnotherKeyAndAnotherSession()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        using ECDsa other = h.NewKey();
        await h.SeedAsync(h.Credential(key));
        string id = DeviceKeyHarness.KeyId(key);

        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyStepUpAsync(id);
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyStepUpAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.Sign(other, challenge)
                )
            )
        );
        AuthenticationActor actor = h.F.Authority.Actor;
        h.F.Authority.Actor = actor with { SessionBinding = "another-binding" };
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyStepUpAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.Sign(key, challenge)
                )
            )
        );
        h.F.Authority.Actor = actor;
        await h.Service.CompleteDeviceKeyStepUpAsync(
            challenge.ChallengeId,
            DeviceKeyHarness.Sign(key, challenge)
        );

        // An enrollment challenge is not a step-up challenge, nor the reverse.
        h.Elevate();
        DeviceKeyChallenge enroll =
            await h.Service.BeginDeviceKeyEnrollmentAsync("Other");
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyStepUpAsync(
                    enroll.ChallengeId,
                    DeviceKeyHarness.Sign(key, enroll)
                )
            )
        );
        DeviceKeyChallenge again = await h.Service.BeginDeviceKeyStepUpAsync(
            id
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyEnrollmentAsync(
                    again.ChallengeId,
                    DeviceKeyHarness.PublicKey(other),
                    DeviceKeyHarness.Sign(other, again)
                )
            )
        );
    }

    [Fact]
    public async Task ARemovedKeyCannotCompleteAChallengeBegunBeforeItsRemoval()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        using ECDsa second = h.NewKey();
        await h.SeedAsync(
            h.Credential(key),
            h.Credential(second, name: "iPad")
        );
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyStepUpAsync(
                DeviceKeyHarness.KeyId(key)
            );
        h.Elevate();
        await h.Service.RemoveFactorAsync(DeviceKeyHarness.KeyId(key));

        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.CompleteDeviceKeyStepUpAsync(
                    challenge.ChallengeId,
                    DeviceKeyHarness.Sign(key, challenge)
                )
            )
        );
    }

    [Fact]
    public async Task AnImpersonationSessionCannotEnrollOrStepUpWithAKey()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.SeedAsync(h.Credential(key));
        h.F.Authority.Actor = h.F.Authority.Actor with
        {
            Impersonator = new(
                new("cloud", TestUserIds.Of("staff-1")),
                Guid.NewGuid()
            ),
        };

        StrongAuthenticationException refused =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                h.Service.BeginDeviceKeyEnrollmentAsync("iPhone")
            );
        Assert.Equal(
            ImpersonationActions.FactorManagement,
            Assert.IsType<ImpersonationRefusedError>(refused.ClientError).Action
        );
        foreach (
            Func<Task> action in new Func<Task>[]
            {
                () =>
                    h.Service.BeginDeviceKeyStepUpAsync(
                        DeviceKeyHarness.KeyId(key)
                    ),
                () => h.Service.CompleteDeviceKeyStepUpAsync("x", "y"),
            }
        )
        {
            refused = await Assert.ThrowsAsync<StrongAuthenticationException>(
                action
            );
            Assert.Equal(
                ImpersonationActions.StepUp,
                Assert
                    .IsType<ImpersonationRefusedError>(refused.ClientError)
                    .Action
            );
        }
        refused = await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            h.Service.CompleteDeviceKeyEnrollmentAsync("x", "y", "z")
        );
        Assert.Equal(
            ImpersonationActions.FactorManagement,
            Assert.IsType<ImpersonationRefusedError>(refused.ClientError).Action
        );
    }

    [Fact]
    public async Task AnActionStepUpNamesTheActionAndItsProofSpendsOnlyOnThatChallenge()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.SeedAsync(h.Credential(key));
        var session = Guid.NewGuid();
        h.F.Authority.Actor = h.F.Authority.Actor with { SessionId = session };
        var row = Guid.NewGuid();
        h.Actions.Open = FakeActions.Challenge(row, session);
        string action = FakeActions.IdOf(row);
        string id = DeviceKeyHarness.KeyId(key);

        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyStepUpAsync(id, action);

        string[] lines = DeviceKeyHarness.Lines(challenge);
        Assert.Equal("purpose:action", lines[1]);
        Assert.Equal("action:project.delete", lines[7]);
        Assert.Equal("confirmation:" + action, lines[8]);
        Assert.Equal((action, session), Assert.Single(h.Actions.Asked));
        AuthenticationTicket ticket =
            await h.Service.CompleteDeviceKeyStepUpAsync(
                challenge.ChallengeId,
                DeviceKeyHarness.Sign(key, challenge)
            );
        Assert.Equal(
            action,
            Assert
                .Single((await h.AccountAsync()).Completions)
                .ActionChallengeId
        );

        // Not the host's own redemption or the assurance wrapper: a bound
        // proof answers InvalidProof there and stays. InteractiveSessionStore
        // tests cover /elevate.
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.RedeemAsync(
                    ticket.Token,
                    h.F.Subject,
                    AuthenticationPurpose.StepUp
                )
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.RedeemStepUpAsync(
                    ticket.Token,
                    h.F.Subject,
                    null,
                    AuthenticationAssurance.Primary,
                    default
                )
            )
        );
        // Not another action's verification.
        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.RedeemStepUpAsync(
                    ticket.Token,
                    h.F.Subject,
                    null,
                    AuthenticationAssurance.Primary,
                    default,
                    FakeActions.IdOf(Guid.NewGuid())
                )
            )
        );
        Assert.Single((await h.AccountAsync()).Completions);

        VerifiedAuthentication? proof = await h.Service.RedeemStepUpAsync(
            ticket.Token,
            h.F.Subject,
            null,
            AuthenticationAssurance.Primary,
            default,
            action
        );
        Assert.Equal(StrongAuthenticationMethods.DeviceKey, proof!.Method);
        Assert.Empty((await h.AccountAsync()).Completions);
    }

    [Fact]
    public async Task AnUnboundDeviceKeyProofIsRefusedUnspentByAVerificationAndStillServesTheWrapper()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.SeedAsync(h.Credential(key));
        DeviceKeyChallenge challenge =
            await h.Service.BeginDeviceKeyStepUpAsync(
                DeviceKeyHarness.KeyId(key)
            );
        AuthenticationTicket ticket =
            await h.Service.CompleteDeviceKeyStepUpAsync(
                challenge.ChallengeId,
                DeviceKeyHarness.Sign(key, challenge)
            );
        string action = FakeActions.IdOf(Guid.NewGuid());

        Assert.Equal(
            "Authentication.InvalidProof",
            await h.CodeAsync(() =>
                h.Service.RedeemStepUpAsync(
                    ticket.Token,
                    h.F.Subject,
                    null,
                    AuthenticationAssurance.Primary,
                    default,
                    action
                )
            )
        );
        Assert.Single((await h.AccountAsync()).Completions);
        VerifiedAuthentication? proof = await h.Service.RedeemStepUpAsync(
            ticket.Token,
            h.F.Subject,
            null,
            AuthenticationAssurance.Primary,
            default
        );
        Assert.Equal(StrongAuthenticationMethods.DeviceKey, proof!.Method);
    }

    [Fact]
    public async Task ATotpProofIsAcceptedUnboundByAVerification()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        TotpEnrollment totp = await h.F.EnrollTotpAsync();
        h.F.Clock.Advance();
        h.F.Authority.Actor = h.F.Authority.Actor with
        {
            AuthenticatedAt = h.F.Clock.GetUtcNow(),
        };
        AuthenticationOptions begun = await h.Service.BeginVerificationAsync(
            StrongAuthenticationMethods.Totp
        );
        AuthenticationTicket ticket = await h.Service.CompleteVerificationAsync(
            begun.ChallengeId,
            h.F.Code(totp.SharedSecret)
        );

        VerifiedAuthentication? proof = await h.Service.RedeemStepUpAsync(
            ticket.Token,
            h.F.Subject,
            null,
            AuthenticationAssurance.Primary,
            default,
            FakeActions.IdOf(Guid.NewGuid())
        );

        Assert.Equal(StrongAuthenticationMethods.Totp, proof!.Method);
    }

    [Fact]
    public async Task ABeginForAnActionThatIsNotOpenOrNotRegisteredIsRefused()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.SeedAsync(h.Credential(key));
        string id = DeviceKeyHarness.KeyId(key);
        var session = Guid.NewGuid();
        h.F.Authority.Actor = h.F.Authority.Actor with { SessionId = session };

        // Unknown, foreign, expired or verified: the store answers null.
        Assert.Equal(
            "Authentication.ActionChallengeExpired",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(
                    id,
                    FakeActions.IdOf(Guid.NewGuid())
                )
            )
        );
        h.Actions.Open = FakeActions.Challenge(Guid.NewGuid(), Guid.NewGuid());
        Assert.Equal(
            "Authentication.ActionChallengeExpired",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(
                    id,
                    h.Actions.Open.ChallengeId
                )
            )
        );
        Assert.Equal(
            409,
            Tasselli.Kernel.AspNetCore.ErrorHttpStatus.Resolve(
                new StrongAuthenticationException(
                    "Authentication.ActionChallengeExpired"
                ).ClientError
                    ?? Error.Conflict("x", "y")
            )
        );
        foreach (string malformed in new[] { "", "short", new string('!', 22) })
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await h.CodeAsync(() =>
                    h.Service.BeginDeviceKeyStepUpAsync(id, malformed)
                )
            );
        }
        h.F.Authority.Actor = h.F.Authority.Actor with { SessionId = null };
        Assert.Equal(
            "Authentication.ActionChallengeExpired",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(
                    id,
                    FakeActions.IdOf(Guid.NewGuid())
                )
            )
        );

        h.ActionsRegistered = false;
        h.Build();
        Assert.Equal(
            "Authentication.InvalidInput",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(
                    id,
                    FakeActions.IdOf(Guid.NewGuid())
                )
            )
        );
        Assert.Empty((await h.AccountAsync()).Completions);
    }

    [Fact]
    public async Task AFactorResetOfTheDeviceKeysLeavesNoKeyToStepUpWith()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.SeedAsync(h.Credential(key));
        await h.Service.ResetFactorsAsync(
            h.F.Subject,
            Guid.NewGuid(),
            FactorResetScope.DeviceKeys,
            "operator:7"
        );

        Assert.Empty((await h.AccountAsync()).DeviceKeys);
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await h.CodeAsync(() =>
                h.Service.BeginDeviceKeyStepUpAsync(DeviceKeyHarness.KeyId(key))
            )
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RevokeAllAndRevokeOthersEndSessionsAndKeepTheDeviceKeys(
        bool all
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        f.Base.Clock.Advance();
        SessionGrant current = await f.LoginAsync(SessionProfile.Native);
        AuthenticationAccount account = await f.Base.Store.ReadAsync(
            f.Base.Subject,
            default
        ) ?? AuthenticationRules.Empty(f.Base.Subject);
        Assert.True(
            await f.Base.Store.TryCommitAsync(
                new(
                    account with
                    {
                        DeviceKeys =
                        [
                            new(
                                DeviceKeyHarness.KeyId(key),
                                "iPhone",
                                DeviceKeyHarness.PublicKey(key),
                                "ES256",
                                "ios",
                                f.Base.Clock.GetUtcNow()
                            ),
                        ],
                    },
                    account.Version,
                    null,
                    f.Base.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );

        if (all)
        {
            await f.Sessions.RevokeAsync(
                current.AccessToken,
                f.Client(current),
                null,
                true
            );
        }
        else
        {
            await f.Sessions.RevokeOtherSessionsAsync(
                current.AccessToken,
                f.Client(current)
            );
        }

        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );
        AuthenticationAccount after = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        Assert.Equal(
            DeviceKeyHarness.KeyId(key),
            Assert.Single(after.DeviceKeys).Id
        );
    }

    private sealed class RacingStore(
        IStrongAuthenticationStore inner,
        Func<Task> race
    ) : IStrongAuthenticationStore
    {
        private Func<Task>? _race = race;

        public int Commits { get; private set; }

        public bool SupportsRevokeOthers => inner.SupportsRevokeOthers;

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => inner.ReadAsync(subject, cancellationToken);

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) =>
            inner.FindByPasskeyAsync(
                authority,
                credentialId,
                cancellationToken
            );

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => inner.CreateChallengeAsync(challenge, cancellationToken);

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => inner.ReadChallengeAsync(challengeId, cancellationToken);

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.TryReserveAttemptAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );

        public async Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        )
        {
            Commits++;
            if (_race is { } race)
            {
                _race = null;
                await race();
            }
            return await inner.TryCommitAsync(commit, cancellationToken);
        }

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.RegisterFailureAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );
    }
}
