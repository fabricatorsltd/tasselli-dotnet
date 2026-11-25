using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class TotpLabelTests
{
    private static readonly string DefaultLabel =
        "otpauth://totp/Test%20product%3A" + TestUserIds.Text("user-1") + "?";

    [Fact]
    public async Task LabelKeepsTheUserIdWithoutASource()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();

        TotpEnrollment enrollment =
            await fixture.Service.BeginTotpEnrollmentAsync("Device");

        Assert.Equal(
            DefaultLabel
                + "secret="
                + enrollment.SharedSecret
                + "&issuer=Test%20product&algorithm=SHA1&digits=6&period=30",
            enrollment.ProvisioningUri.AbsoluteUri
        );
    }

    [Fact]
    public async Task LabelKeepsTheUserIdForANullDescription()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();

        TotpEnrollment enrollment = await Service(fixture, null)
            .BeginTotpEnrollmentAsync("Device");

        Assert.StartsWith(
            DefaultLabel,
            enrollment.ProvisioningUri.AbsoluteUri,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task LabelUsesTheProductNamePercentEncoded()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();

        TotpEnrollment enrollment = await Service(
                fixture,
                new(" José Ü ", "ignored")
            )
            .BeginTotpEnrollmentAsync("Device");

        // Trimmed and NFC-normalized before percent-encoding.
        Assert.StartsWith(
            "otpauth://totp/Test%20product%3AJos%C3%A9%20%C3%9C?secret=",
            enrollment.ProvisioningUri.AbsoluteUri,
            StringComparison.Ordinal
        );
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
    [InlineData("colon")]
    public async Task LabelFallsBackToTheUserIdOnAnInvalidName(string kind)
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        string name =
            kind == "colon" ? "Example:ada" : PasskeyTests.InvalidName(kind);

        TotpEnrollment enrollment = await Service(
                fixture,
                new(name, "Ada Lovelace")
            )
            .BeginTotpEnrollmentAsync("Device");

        Assert.StartsWith(
            DefaultLabel,
            enrollment.ProvisioningUri.AbsoluteUri,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task LabelAcceptsSixtyFourUtf8Bytes()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        string name = new('è', 32);

        TotpEnrollment enrollment = await Service(fixture, new(name, name))
            .BeginTotpEnrollmentAsync("Device");

        Assert.StartsWith(
            "otpauth://totp/Test%20product%3A"
                + string.Concat(Enumerable.Repeat("%C3%A8", 32))
                + "?",
            enrollment.ProvisioningUri.AbsoluteUri,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task SourceExceptionsPropagateBeforeAChallengeExists()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();
        StrongAuthenticationService service = new(
            fixture.Store,
            fixture.Authority,
            Options(),
            fixture.Clock,
            new AuthenticationActorScope(),
            [],
            new PasskeyTests.FailingEntitySource()
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.BeginTotpEnrollmentAsync("Device")
        );
        await using StrongAuthenticationTests.AuthenticationContext context =
            fixture.Factory.CreateDbContext();
        Assert.Empty(
            await context.Set<AuthenticationChallengeRecord>().ToListAsync()
        );
    }

    [Fact]
    public async Task ContainerPicksTheSourceWhenRegisteredAndRunsWithoutIt()
    {
        await using var fixture =
            new StrongAuthenticationTests.AuthenticationFixture();
        await fixture.InitializeAsync();

        Assert.StartsWith(
            "otpauth://totp/Test%20product%3Aada%40example.test?",
            await LabelFromContainerAsync(
                fixture,
                new PasskeyTests.FixedEntitySource(
                    new("ada@example.test", "Ada Lovelace")
                )
            ),
            StringComparison.Ordinal
        );
        Assert.StartsWith(
            DefaultLabel,
            await LabelFromContainerAsync(fixture, null),
            StringComparison.Ordinal
        );
    }

    private static async Task<string> LabelFromContainerAsync(
        StrongAuthenticationTests.AuthenticationFixture fixture,
        IAccountDisplayNameSource? source
    )
    {
        IServiceCollection services = new ServiceCollection()
            .AddSingleton<IStrongAuthenticationStore>(fixture.Store)
            .AddSingleton<IStrongAuthenticationAuthority>(fixture.Authority)
            .AddSingleton<TimeProvider>(fixture.Clock)
            .AddStrongAuthentication(options =>
            {
                options.Authority = fixture.Subject.Authority;
                options.Issuer = "Test product";
                options.Methods =
                    StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Recovery;
            });
        if (source is not null)
        {
            services.AddSingleton(source);
        }
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        TotpEnrollment enrollment = await scope
            .ServiceProvider.GetRequiredService<StrongAuthenticationService>()
            .BeginTotpEnrollmentAsync("Device");
        return enrollment.ProvisioningUri.AbsoluteUri;
    }

    private static StrongAuthenticationService Service(
        StrongAuthenticationTests.AuthenticationFixture fixture,
        AccountDisplayNames? names
    ) =>
        new(
            fixture.Store,
            fixture.Authority,
            Options(),
            fixture.Clock,
            new AuthenticationActorScope(),
            [],
            new PasskeyTests.FixedEntitySource(names)
        );

    private static IOptions<StrongAuthenticationOptions> Options() =>
        Microsoft.Extensions.Options.Options.Create(
            new StrongAuthenticationOptions
            {
                Authority = "cloud",
                Issuer = "Test product",
                Methods =
                    StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Recovery,
            }
        );
}
