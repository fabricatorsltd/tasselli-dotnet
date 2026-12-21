using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class PasskeyTests
{
    [Fact]
    public async Task AnOldAdmittedSessionCanUseFreshUserVerifiedPasskeyStepUp()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Device passkey"
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            AllowStepUpFromExistingSession = true,
        };
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        AuthenticationOptions stepUp = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );
        fixture.Commands.Clear();
        AuthenticationTicket ticket = await service.CompletePasskeyStepUpAsync(
            stepUp.ChallengeId,
            device.Assert(stepUp.PublicKeyJson)
        );
        VerifiedAuthentication proof = await service.RedeemAsync(
            ticket.Token,
            fixture.Subject,
            AuthenticationPurpose.StepUp
        );
        // Neither commit changed a credential id, so the index rows of the
        // account are not read or rewritten.
        Assert.Equal(0, fixture.Commands.Of("", "authentication_credentials"));
        Assert.Equal(
            AuthenticationAssurance.PhishingResistant,
            proof.Assurance
        );
        Assert.Equal(fixture.Clock.GetUtcNow(), proof.AuthenticatedAt);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            service.CompletePasskeyStepUpAsync(
                stepUp.ChallengeId,
                device.Assert(stepUp.PublicKeyJson)
            )
        );
    }

    // A host's verifier hands back its own copy of the account, here with one
    // more passkey: the commit writes it, so the index gets its row.
    [Fact]
    public async Task AVerifierThatChangesTheCredentialsStillUpdatesTheIndex()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            new AddingVerifier(Verifier(fixture, services))
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Device passkey"
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            AllowStepUpFromExistingSession = true,
        };
        AuthenticationOptions stepUp = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );
        await service.CompletePasskeyStepUpAsync(
            stepUp.ChallengeId,
            device.Assert(stepUp.PublicKeyJson)
        );

        Assert.Equal(
            2,
            (await fixture.Store.ReadAsync(fixture.Subject, default))!
                .Passkeys
                .Length
        );
        Assert.Equal(
            fixture.Subject,
            (
                await fixture.Store.FindByPasskeyAsync(
                    fixture.Subject.Authority,
                    AddingVerifier.Added,
                    default
                )
            )?.Subject
        );
    }

    [Fact]
    public async Task NativeVerifierRegistersAndAuthenticatesDiscoverablePasskey()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        NativePasskeyVerifier verifier = Verifier(fixture, services);
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            verifier
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Device passkey"
        );
        AuthenticationAccount stored = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.True(Assert.Single(stored.Passkeys).IsUserVerified);
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Subject = null,
            Assurance = AuthenticationAssurance.None,
            AuthenticatedAt = null,
        };
        AuthenticationOptions login = await service.BeginPasskeyLoginAsync();
        fixture.Commands.Clear();
        AuthenticationTicket ticket = await service.CompletePasskeyLoginAsync(
            login.ChallengeId,
            device.Assert(login.PublicKeyJson)
        );
        // The credential id and its account in one read.
        Assert.Equal(
            1,
            fixture.Commands.Of("SELECT", "authentication_accounts")
        );
        Assert.Equal(1, fixture.Commands.Of("SELECT", "\"CredentialHash\" = "));
        Assert.Equal(
            AuthenticationAssurance.PhishingResistant,
            ticket.Assurance
        );
        Assert.Equal(
            fixture.Clock.GetUtcNow(),
            (await fixture.Store.ReadAsync(fixture.Subject, default))!
                .Passkeys.Single()
                .LastUsedAt
        );
        VerifiedAuthentication proof = await service.RedeemAsync(
            ticket.Token,
            fixture.Subject,
            AuthenticationPurpose.Login
        );
        Assert.Equal(fixture.Subject, proof.Subject);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            service.CompletePasskeyLoginAsync(
                login.ChallengeId,
                device.Assert(login.PublicKeyJson)
            )
        );
    }

    [Theory]
    [InlineData("origin")]
    [InlineData("rp")]
    [InlineData("verification")]
    [InlineData("challenge")]
    public async Task NativeRegistrationRejectsInvalidProtocolEvidence(
        string failure
    )
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        NativePasskeyVerifier verifier = Verifier(fixture, services);
        AuthenticationAccount account = AuthenticationRules.Empty(
            fixture.Subject
        );
        PasskeyOptions options = await verifier.CreateRegistrationAsync(
            account,
            default
        );
        using var device = new SoftwareAuthenticator();
        string credential = device.Register(options.PublicKeyJson, failure);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            verifier.VerifyRegistrationAsync(
                account,
                options.State,
                credential,
                default
            )
        );
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("origin")]
    [InlineData("verification")]
    [InlineData("challenge")]
    [InlineData("rp")]
    public async Task NativeAssertionRejectsInvalidProof(string failure)
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        NativePasskeyVerifier verifier = Verifier(fixture, services);
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            verifier
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Device passkey"
        );
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        PasskeyOptions options = await verifier.CreateAssertionAsync(
            fixture.Subject.Authority,
            account,
            default
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            verifier.VerifyAssertionAsync(
                fixture.Subject.Authority,
                account,
                options.State,
                device.Assert(options.PublicKeyJson, failure),
                default
            )
        );
    }

    [Theory]
    [InlineData("http://login.example.test")]
    [InlineData("https://evil.test")]
    [InlineData("https://login.example.test/path")]
    [InlineData("https://login.example.test?query=1")]
    public void OriginsMustBeExplicitHttpsAuthorities(string origin)
    {
        Assert.False(
            new NativePasskeyOptions
            {
                RelyingPartyId = "example.test",
                Origins = [origin],
            }.IsValid()
        );
    }

    [Fact]
    public void RelyingPartyIdAndOriginCountAreBoundedInclusively()
    {
        string longest = string.Join(
            '.',
            new string('a', 63),
            new string('b', 63),
            new string('c', 63),
            new string('d', 61)
        );
        string tooLong = string.Join(
            '.',
            new string('a', 63),
            new string('b', 63),
            new string('c', 63),
            new string('d', 62)
        );
        string[] ten =
        [
            .. Enumerable
                .Range(0, 10)
                .Select(i => "https://s" + i + ".example.test"),
        ];

        Assert.Equal(253, longest.Length);
        Assert.True(
            new NativePasskeyOptions
            {
                RelyingPartyId = longest,
                Origins = ["https://" + longest],
            }.IsValid()
        );
        Assert.False(
            new NativePasskeyOptions
            {
                RelyingPartyId = tooLong,
                Origins = ["https://" + tooLong],
            }.IsValid()
        );
        Assert.True(
            new NativePasskeyOptions
            {
                RelyingPartyId = "example.test",
                Origins = ten,
            }.IsValid()
        );
        Assert.False(
            new NativePasskeyOptions
            {
                RelyingPartyId = "example.test",
                Origins = [.. ten, "https://s10.example.test"],
            }.IsValid()
        );
        Assert.False(
            new NativePasskeyOptions
            {
                RelyingPartyId = "example.test",
                Origins = [],
            }.IsValid()
        );
    }

    [Fact]
    public async Task RegistrationKeepsTheDefaultNamesWithoutAnEntitySource()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        using JsonDocument options = await RegistrationOptionsAsync(
            Verifier(fixture, services),
            fixture
        );
        JsonElement user = options.RootElement.GetProperty("user");
        Assert.Equal(
            TestUserIds.Text("user-1"),
            user.GetProperty("name").GetString()
        );
        Assert.Equal("Account", user.GetProperty("displayName").GetString());
        Assert.Equal(
            "example.test",
            options
                .RootElement.GetProperty("rp")
                .GetProperty("name")
                .GetString()
        );
    }

    [Fact]
    public async Task RegistrationKeepsTheDefaultNamesForANullDescription()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = EntitySource(null);
        using JsonDocument options = await RegistrationOptionsAsync(
            Verifier(fixture, services),
            fixture
        );
        JsonElement user = options.RootElement.GetProperty("user");
        Assert.Equal(
            TestUserIds.Text("user-1"),
            user.GetProperty("name").GetString()
        );
        Assert.Equal("Account", user.GetProperty("displayName").GetString());
    }

    [Fact]
    public async Task RegistrationUsesProductNamesAndKeepsTheSubjectHandle()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = EntitySource(
            new("  ada@example.test ", "Ada Lovelace")
        );
        NativePasskeyVerifier verifier = Verifier(
            fixture,
            services,
            "Example Product"
        );
        AuthenticationAccount account = AuthenticationRules.Empty(
            fixture.Subject
        );
        PasskeyOptions options = await verifier.CreateRegistrationAsync(
            account,
            default
        );
        using (var document = JsonDocument.Parse(options.PublicKeyJson))
        {
            JsonElement root = document.RootElement;
            JsonElement user = root.GetProperty("user");
            Assert.Equal(
                "ada@example.test",
                user.GetProperty("name").GetString()
            );
            Assert.Equal(
                "Ada Lovelace",
                user.GetProperty("displayName").GetString()
            );
            Assert.Equal(
                WebEncoders.Base64UrlEncode(
                    Encoding.UTF8.GetBytes(
                        AuthenticationRules.SubjectKey(fixture.Subject)
                    )
                ),
                user.GetProperty("id").GetString()
            );
            JsonElement relyingParty = root.GetProperty("rp");
            Assert.Equal(
                "Example Product",
                relyingParty.GetProperty("name").GetString()
            );
            Assert.Equal(
                "example.test",
                relyingParty.GetProperty("id").GetString()
            );
        }
        using var device = new SoftwareAuthenticator();
        PasskeyCredential credential = await verifier.VerifyRegistrationAsync(
            account,
            options.State,
            device.Register(options.PublicKeyJson),
            default
        );
        Assert.True(credential.IsUserVerified);
    }

    [Theory]
    [InlineData("blank")]
    [InlineData("control")]
    [InlineData("bidi")]
    [InlineData("zero-width")]
    [InlineData("private-use")]
    [InlineData("surrogate")]
    [InlineData("line-separator")]
    [InlineData("ascii-65-bytes")]
    [InlineData("utf8-65-bytes")]
    public async Task RegistrationFallsBackPerFieldOnInvalidProductNames(
        string kind
    )
    {
        string invalid = InvalidName(kind);
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider nameInvalid = EntitySource(
            new(invalid, "Ada Lovelace")
        );
        using (
            JsonDocument options = await RegistrationOptionsAsync(
                Verifier(fixture, nameInvalid),
                fixture
            )
        )
        {
            JsonElement user = options.RootElement.GetProperty("user");
            Assert.Equal(
                TestUserIds.Text("user-1"),
                user.GetProperty("name").GetString()
            );
            Assert.Equal(
                "Ada Lovelace",
                user.GetProperty("displayName").GetString()
            );
        }
        using ServiceProvider displayInvalid = EntitySource(
            new("ada@example.test", invalid)
        );
        using (
            JsonDocument options = await RegistrationOptionsAsync(
                Verifier(fixture, displayInvalid),
                fixture
            )
        )
        {
            JsonElement user = options.RootElement.GetProperty("user");
            Assert.Equal(
                "ada@example.test",
                user.GetProperty("name").GetString()
            );
            Assert.Equal(
                "Account",
                user.GetProperty("displayName").GetString()
            );
        }
    }

    [Fact]
    public async Task RegistrationAcceptsSixtyFourUtf8Bytes()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        string name = new('\u00E8', 32);
        using ServiceProvider services = EntitySource(new(name, name));
        using JsonDocument options = await RegistrationOptionsAsync(
            Verifier(fixture, services),
            fixture
        );
        JsonElement user = options.RootElement.GetProperty("user");
        Assert.Equal(name, user.GetProperty("name").GetString());
        Assert.Equal(name, user.GetProperty("displayName").GetString());
    }

    [Fact]
    public async Task EntitySourceExceptionsPropagate()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddSingleton<IAccountDisplayNameSource>(new FailingEntitySource())
            .BuildServiceProvider();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Verifier(fixture, services)
                .CreateRegistrationAsync(
                    AuthenticationRules.Empty(fixture.Subject),
                    default
                )
        );
    }

    [Theory]
    [InlineData("blank")]
    [InlineData("bidi")]
    [InlineData("ascii-65-bytes")]
    public void RelyingPartyNameMustBeDisplayText(string kind)
    {
        Assert.False(
            new NativePasskeyOptions
            {
                RelyingPartyId = "example.test",
                Origins = ["https://login.example.test"],
                RelyingPartyName = InvalidName(kind),
            }.IsValid()
        );
        Assert.True(
            new NativePasskeyOptions
            {
                RelyingPartyId = "example.test",
                Origins = ["https://login.example.test"],
                RelyingPartyName = "Example Product",
            }.IsValid()
        );
    }

    [Fact]
    public async Task PasskeysDisabledByTheOptionsNeitherEnrollNorBeginALogin()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery,
            Verifier(fixture, services)
        );
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.BeginPasskeyEnrollmentAsync()
                )
            ).Code
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Subject = null,
            Assurance = AuthenticationAssurance.None,
            AuthenticatedAt = null,
        };
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.BeginPasskeyLoginAsync()
                )
            ).Code
        );
    }

    [Fact]
    public async Task AnActorFromAnotherAuthorityCannotBeginAPasskeyLogin()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            Verifier(fixture, services)
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Subject = new("another-authority", TestUserIds.Of("user-1")),
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.BeginPasskeyLoginAsync()
            );

        Assert.Equal("Authentication.AccessDenied", error.Code);
    }

    [Fact]
    public async Task ThePasskeyLimitHoldsAtTheBeginAndBeforeTheCompletionVerifies()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        NativePasskeyVerifier verifier = Verifier(fixture, services);
        StrongAuthenticationService Limited(int maximum) =>
            new(
                fixture.Store,
                fixture.Authority,
                Options.Create(
                    new StrongAuthenticationOptions
                    {
                        Authority = fixture.Subject.Authority,
                        Issuer = "Test product",
                        Methods = StrongAuthenticationMethods.Passkey,
                        MaximumPasskeys = maximum,
                    }
                ),
                fixture.Clock,
                verifier
            );
        StrongAuthenticationService three = Limited(3);
        StrongAuthenticationService two = Limited(2);
        using var phone = new SoftwareAuthenticator();
        using var laptop = new SoftwareAuthenticator();
        using var tablet = new SoftwareAuthenticator();
        await EnrollAsync(phone, "Phone");
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.PhishingResistant,
        };
        await EnrollAsync(laptop, "Laptop");
        Assert.Equal(2, (await three.ListFactorsAsync()).Length);
        Assert.Equal(
            "Authentication.FactorLimit",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    two.BeginPasskeyEnrollmentAsync()
                )
            ).Code
        );

        // A limit lowered after the begin refuses the completion before the
        // credential is verified, so a bad one is not counted as a failure.
        AuthenticationOptions registration =
            await three.BeginPasskeyEnrollmentAsync();
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                two.CompletePasskeyEnrollmentAsync(
                    registration.ChallengeId,
                    tablet.Register(registration.PublicKeyJson, "origin"),
                    "Tablet"
                )
            );

        Assert.Equal("Authentication.FactorLimit", error.Code);
        Assert.Equal(2, (await three.ListFactorsAsync()).Length);

        async Task EnrollAsync(SoftwareAuthenticator device, string name)
        {
            AuthenticationOptions options =
                await three.BeginPasskeyEnrollmentAsync();
            await three.CompletePasskeyEnrollmentAsync(
                options.ChallengeId,
                device.Register(options.PublicKeyJson),
                name
            );
        }
    }

    [Fact]
    public async Task APasskeyEnrollmentBegunBeforeAnotherFactorChangeCannotComplete()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Recovery,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await fixture.EnrollTotpAsync();
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.MultiFactor,
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePasskeyEnrollmentAsync(
                    registration.ChallengeId,
                    device.Register(registration.PublicKeyJson),
                    "Phone"
                )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        Assert.Empty(
            (await fixture.Store.ReadAsync(fixture.Subject, default))!.Passkeys
        );
    }

    [Fact]
    public async Task ACredentialOfUpTo65536CharactersIsVerified()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions oversized =
            await service.BeginPasskeyEnrollmentAsync();
        string padded = Padded(device.Register(oversized.PublicKeyJson));
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePasskeyEnrollmentAsync(
                    oversized.ChallengeId,
                    padded + " ",
                    "Phone"
                )
            );
        Assert.Equal("Authentication.InvalidInput", error.Code);
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();

        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            Padded(device.Register(registration.PublicKeyJson)),
            "Phone"
        );

        Assert.Single(await service.ListFactorsAsync());

        static string Padded(string credential) =>
            credential + new string(' ', 65536 - credential.Length);
    }

    [Fact]
    public async Task ABlankCredentialIsInvalidInput()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions blank =
            await service.BeginPasskeyEnrollmentAsync();
        Assert.Equal(
            "Authentication.InvalidInput",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.CompletePasskeyEnrollmentAsync(
                        blank.ChallengeId,
                        " ",
                        "Phone"
                    )
                )
            ).Code
        );
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        AuthenticationOptions stepUp = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePasskeyStepUpAsync(stepUp.ChallengeId, " ")
            );

        Assert.Equal("Authentication.InvalidInput", error.Code);
    }

    [Fact]
    public async Task APasskeyStepUpIsCompletedOnlyByAPrimaryActor()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        AuthenticationOptions stepUp = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.None,
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePasskeyStepUpAsync(
                    stepUp.ChallengeId,
                    device.Assert(stepUp.PublicKeyJson)
                )
            );

        Assert.Equal("Authentication.PrimaryRequired", error.Code);
    }

    [Fact]
    public async Task AFactorIsRenamedWithoutAStepUpAndWithoutEndingAnything()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Recovery,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.MultiFactor,
        };
        await fixture.EnrollTotpAsync();
        // An old password session: every other factor change asks for more.
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.Primary,
            AuthenticatedAt = fixture.Clock.GetUtcNow().AddDays(-1),
        };
        AuthenticationAccount before = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        string passkey = before.Passkeys.Single().Id;
        string totp = before.Totp!.Id;

        await service.RenameFactorAsync(passkey, new string('x', 80));
        await service.RenameFactorAsync(totp, "Tablet app");

        AuthenticationAccount after = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.Equal(new string('x', 80), after.Passkeys.Single().Name);
        Assert.Equal("Tablet app", after.Totp!.Name);
        Assert.Equal(before.Version + 2, after.Version);
        Assert.Equal(before.SecurityVersion, after.SecurityVersion);
        Assert.Equal(before.SessionVersion, after.SessionVersion);
        Assert.Equal(before.CredentialVersion, after.CredentialVersion);
        Assert.Equal(2, await RenamesAsync());

        // The same name again writes nothing.
        await service.RenameFactorAsync(totp, "Tablet app");
        Assert.Equal(2, await RenamesAsync());

        foreach (
            (string id, string name, string code) in new[]
            {
                (passkey, "", "Authentication.InvalidInput"),
                (passkey, new string('x', 81), "Authentication.InvalidInput"),
                ("", "Phone", "Authentication.InvalidInput"),
                ("unknown", "Phone", "Authentication.FactorUnavailable"),
            }
        )
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.RenameFactorAsync(id, name)
                );
            Assert.Equal(code, error.Code);
        }

        async Task<int> RenamesAsync()
        {
            await using StrongAuthenticationTests.AuthenticationContext context =
                fixture.Factory.CreateDbContext();
            return await context
                .Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.FactorRenamed"
                );
        }
    }

    [Fact]
    public async Task AFactorReportsItsLastUseOnlyOnceUsedAndKeepsItsNewName()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Recovery,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.MultiFactor,
        };
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            SecurityVersion = (
                await fixture.Store.ReadAsync(fixture.Subject, default)
            )!.SecurityVersion,
        };
        Assert.All(await service.ListFactorsAsync(), factor =>
            Assert.Null(factor.LastUsedAt)
        );

        fixture.Clock.Advance();
        AuthenticationOptions stepUp = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );
        string passkey = (await service.ListFactorsAsync())
            .Single(factor =>
                factor.Method == StrongAuthenticationMethods.Passkey
            )
            .Id;
        await service.RenameFactorAsync(passkey, "Work phone");
        await service.CompletePasskeyStepUpAsync(
            stepUp.ChallengeId,
            device.Assert(stepUp.PublicKeyJson)
        );
        DateTimeOffset passkeyUse = fixture.Clock.GetUtcNow();

        AuthenticationFactor[] factors = [.. await service.ListFactorsAsync()];
        Assert.Equal(("Work phone", passkeyUse), Use(Passkey()));
        Assert.Null(
            factors
                .Single(factor =>
                    factor.Method == StrongAuthenticationMethods.Totp
                )
                .LastUsedAt
        );

        fixture.Clock.Advance();
        AuthenticationOptions challenge = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Totp
        );
        await service.CompleteVerificationAsync(
            challenge.ChallengeId,
            fixture.Code(enrollment.SharedSecret)
        );

        factors = [.. await service.ListFactorsAsync()];
        Assert.Equal(passkeyUse, Passkey().LastUsedAt);
        Assert.Equal(
            fixture.Clock.GetUtcNow(),
            factors
                .Single(factor =>
                    factor.Method == StrongAuthenticationMethods.Totp
                )
                .LastUsedAt
        );

        AuthenticationFactor Passkey() =>
            factors.Single(factor =>
                factor.Method == StrongAuthenticationMethods.Passkey
            );

        static (string, DateTimeOffset?) Use(AuthenticationFactor factor) =>
            (factor.Name, factor.LastUsedAt);
    }

    [Fact]
    public async Task APasskeyUseRacingARenameKeepsTheNewNameAndItsInstant()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        var spy = new LoginConflictTests.CommitSpy { Inner = fixture.Store };
        var service = new StrongAuthenticationService(
            spy,
            fixture.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = fixture.Subject.Authority,
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Passkey,
                }
            ),
            fixture.Clock,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        AuthenticationAccount enrolled = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            SecurityVersion = enrolled.SecurityVersion,
        };
        AuthenticationOptions stepUp = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );
        // Commits after the step-up read the account with the old name.
        spy.Hook = () =>
            service.RenameFactorAsync(
                enrolled.Passkeys.Single().Id,
                "Work phone"
            );

        await service.CompletePasskeyStepUpAsync(
            stepUp.ChallengeId,
            device.Assert(stepUp.PublicKeyJson)
        );

        Assert.Null(spy.Hook);
        PasskeyCredential used = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!.Passkeys.Single();
        Assert.Equal("Work phone", used.Name);
        Assert.Equal(fixture.Clock.GetUtcNow(), used.LastUsedAt);
    }

    [Fact]
    public async Task APasskeyStepUpBegunBeforeAnotherFactorChangeIsRefused()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Recovery,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        AuthenticationOptions stepUp = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.PhishingResistant,
        };
        await fixture.EnrollTotpAsync();

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePasskeyStepUpAsync(
                    stepUp.ChallengeId,
                    device.Assert(stepUp.PublicKeyJson)
                )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        Assert.Empty(
            (
                await fixture.Store.ReadAsync(fixture.Subject, default)
            )!.Completions
        );
    }

    [Fact]
    public async Task ASecondFactorPasskeyIsHeldToTheLoginEpoch()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        // Read before the enrollment moved the credential version.
        var stale = new LoginEpoch(0, 0, 0);
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        AuthenticationOptions login = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey,
            AuthenticationPurpose.Login
        );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePasskeyLoginAsync(
                    login.ChallengeId,
                    device.Assert(login.PublicKeyJson),
                    stale,
                    null,
                    true,
                    default
                )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        Assert.Empty(
            (
                await fixture.Store.ReadAsync(fixture.Subject, default)
            )!.Completions
        );
    }

    [Fact]
    public async Task ABlockedSubjectsPolicyMustStillAllowPasskeys()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Passkey,
            Verifier(fixture, services)
        );
        using var device = new SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Phone"
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Subject = null,
            Assurance = AuthenticationAssurance.None,
            AuthenticatedAt = null,
        };
        AuthenticationOptions login = await service.BeginPasskeyLoginAsync();
        AuthenticationPolicy held = fixture.Authority.Policy with
        {
            Methods =
                StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery,
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePasskeyLoginAsync(
                    login.ChallengeId,
                    device.Assert(login.PublicKeyJson),
                    (_, _) => Task.FromResult<AuthenticationPolicy?>(held),
                    default
                )
            );

        Assert.Equal("Authentication.MethodUnavailable", error.Code);
        Assert.Equal(
            0u,
            Assert
                .Single(
                    (
                        await fixture.Store.ReadAsync(fixture.Subject, default)
                    )!.Passkeys
                )
                .SignCount
        );
    }

    // Options that never passed AddNativePasskeys validation still stop the
    // verifier before it builds a WebAuthn handler.
    [Fact]
    public async Task AVerifierWithInvalidOptionsRefusesToBuildAHandler()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        var verifier = new NativePasskeyVerifier(
            fixture.Store,
            Options.Create(
                new NativePasskeyOptions
                {
                    RelyingPartyId = "example.test",
                    Origins = ["http://login.example.test"],
                }
            ),
            new HttpContextAccessor { HttpContext = new DefaultHttpContext() },
            services
        );

        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            verifier.CreateRegistrationAsync(
                AuthenticationRules.Empty(fixture.Subject),
                default
            )
        );
    }

    // An account-less assertion looks its credential ID up only within the
    // credential and ID length bounds.
    [Fact]
    public async Task AnAssertionCandidateIsLookedUpOnlyWithinTheLengthBounds()
    {
        var store = new PasskeyLookups();
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        var verifier = new NativePasskeyVerifier(
            store,
            Options.Create(
                new NativePasskeyOptions
                {
                    RelyingPartyId = "example.test",
                    Origins = ["https://login.example.test"],
                }
            ),
            new HttpContextAccessor { HttpContext = new DefaultHttpContext() },
            services
        );
        string credential = "{\"id\":\"padded\"}";
        string full = credential + new string(' ', 65536 - credential.Length);

        foreach (
            (string json, string? looked) in new[]
            {
                (full, "padded"),
                (full + " ", null),
                ("{\"id\":\"a\"}", "a"),
                ("{\"id\":\"\"}", null),
                (
                    "{\"id\":\"" + new string('i', 2048) + "\"}",
                    new string('i', 2048)
                ),
                ("{\"id\":\"" + new string('i', 2049) + "\"}", null),
            }
        )
        {
            store.Ids.Clear();
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                verifier.VerifyAssertionAsync(
                    "cloud",
                    null,
                    "state",
                    json,
                    default
                )
            );
            string[] expected = looked is null ? [] : [looked];
            Assert.Equal(expected, store.Ids);
        }
    }

    internal static NativePasskeyVerifier Verifier(
        StrongAuthenticationTests.AuthenticationFixture fixture,
        IServiceProvider services,
        string? relyingPartyName = null
    ) =>
        new(
            fixture.Store,
            Options.Create(
                new NativePasskeyOptions
                {
                    RelyingPartyId = "example.test",
                    Origins = ["https://login.example.test"],
                    RelyingPartyName = relyingPartyName,
                }
            ),
            new HttpContextAccessor { HttpContext = new DefaultHttpContext() },
            services
        );

    internal static string InvalidName(string kind) =>
        kind switch
        {
            "blank" => "   ",
            "control" => "ada\u0007",
            "bidi" => "ada\u202Eevil",
            "zero-width" => "ada\u200Bevil",
            "private-use" => "\uE000ada",
            "surrogate" => "ada" + (char)0xD800,
            "line-separator" => "ada\u2028evil",
            "ascii-65-bytes" => new string('a', 65),
            "utf8-65-bytes" => new string('\u00E8', 32) + "x",
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

    private static async Task<JsonDocument> RegistrationOptionsAsync(
        NativePasskeyVerifier verifier,
        StrongAuthenticationTests.AuthenticationFixture fixture
    ) =>
        JsonDocument.Parse(
            (
                await verifier.CreateRegistrationAsync(
                    AuthenticationRules.Empty(fixture.Subject),
                    default
                )
            ).PublicKeyJson
        );

    private static ServiceProvider EntitySource(AccountDisplayNames? names) =>
        new ServiceCollection()
            .AddSingleton<IAccountDisplayNameSource>(
                new FixedEntitySource(names)
            )
            .BuildServiceProvider();

    // Records the credential IDs looked up; finds no account.
    private sealed class PasskeyLookups : IStrongAuthenticationStore
    {
        public List<string> Ids { get; } = [];

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        )
        {
            Ids.Add(credentialId);
            return Task.FromResult<AuthenticationAccount?>(null);
        }

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class AddingVerifier(IPasskeyVerifier inner)
        : IPasskeyVerifier
    {
        public const string Added = "added-by-the-verifier";

        public Task<PasskeyOptions> CreateRegistrationAsync(
            AuthenticationAccount account,
            CancellationToken cancellationToken
        ) => inner.CreateRegistrationAsync(account, cancellationToken);

        public Task<PasskeyCredential> VerifyRegistrationAsync(
            AuthenticationAccount account,
            string state,
            string credentialJson,
            CancellationToken cancellationToken
        ) =>
            inner.VerifyRegistrationAsync(
                account,
                state,
                credentialJson,
                cancellationToken
            );

        public Task<PasskeyOptions> CreateAssertionAsync(
            string authority,
            AuthenticationAccount? account,
            CancellationToken cancellationToken
        ) => inner.CreateAssertionAsync(authority, account, cancellationToken);

        public async Task<VerifiedPasskey> VerifyAssertionAsync(
            string authority,
            AuthenticationAccount? account,
            string state,
            string credentialJson,
            CancellationToken cancellationToken
        )
        {
            VerifiedPasskey verified = await inner.VerifyAssertionAsync(
                authority,
                account,
                state,
                credentialJson,
                cancellationToken
            );
            return verified with
            {
                Account = verified.Account with
                {
                    Passkeys = verified.Account.Passkeys.Add(
                        verified.Credential with
                        {
                            Id = Added,
                        }
                    ),
                },
            };
        }
    }
}
