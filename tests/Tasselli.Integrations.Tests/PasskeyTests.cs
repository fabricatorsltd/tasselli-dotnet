using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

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
        AuthenticationTicket ticket = await service.CompletePasskeyStepUpAsync(
            stepUp.ChallengeId,
            device.Assert(stepUp.PublicKeyJson)
        );
        VerifiedAuthentication proof = await service.RedeemAsync(
            ticket.Token,
            fixture.Subject,
            AuthenticationPurpose.StepUp
        );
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
        AuthenticationTicket ticket = await service.CompletePasskeyLoginAsync(
            login.ChallengeId,
            device.Assert(login.PublicKeyJson)
        );
        Assert.Equal(
            AuthenticationAssurance.PhishingResistant,
            ticket.Assurance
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
}
