using System.Collections.Immutable;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The last way to sign in, in the two routes that can take it.
public sealed partial class SessionHttpTests
{
    private const LoginMethods DefaultLogin =
        LoginMethods.Password | LoginMethods.Passkey;

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task RemovingTheLastPasskeyWithNoOtherWayInIs409(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await StartLastWayAsync(
            host,
            device,
            profile: profile,
            links: new UnlinkLinks([])
        );
        AuthenticationAccount before = await AccountAsync(host);

        Assert.Equal(
            "Authentication.LastLoginMethod",
            await EnvelopeAsync(
                await DeleteSteppedUpAsync(
                    caller,
                    device,
                    Identity + "/factors/" + before.Passkeys[0].Id
                ),
                HttpStatusCode.Conflict
            )
        );

        AuthenticationAccount after = await AccountAsync(host);
        Assert.Equal(before.CredentialVersion, after.CredentialVersion);
        Assert.Single(after.Passkeys);
    }

    // others: what IOtherLoginMethods answers, null when not registered.
    [Theory]
    // Without the port a stored password counts also with its login off, and
    // a link also without ExternalProvider among the login methods.
    [InlineData(null, false, DefaultLogin, false, false)]
    [InlineData(null, true, DefaultLogin, false, true)]
    [InlineData(null, true, LoginMethods.Passkey, false, true)]
    [InlineData(null, false, DefaultLogin, true, true)]
    // With it a password counts only while its login is on.
    [InlineData(false, false, DefaultLogin, false, false)]
    [InlineData(false, true, DefaultLogin, false, true)]
    [InlineData(false, true, LoginMethods.Passkey, false, false)]
    [InlineData(false, false, DefaultLogin, true, true)]
    [InlineData(true, false, DefaultLogin, false, true)]
    // Email links are the application's to answer for.
    [InlineData(
        false,
        false,
        DefaultLogin | LoginMethods.EmailLink,
        false,
        false
    )]
    // Where Tasselli cannot know, or no passkey signs in, nothing is refused.
    [InlineData(
        null,
        false,
        DefaultLogin | LoginMethods.EmailLink,
        false,
        true
    )]
    [InlineData(null, false, LoginMethods.Password, false, true)]
    [InlineData(false, false, LoginMethods.Password, false, true)]
    public async Task TheLastPasskeyGoesWhenAnotherWayInRemains(
        bool? others,
        bool password,
        LoginMethods methods,
        bool linked,
        bool removed
    )
    {
        await using var host = new HttpFixture();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await StartLastWayAsync(
            host,
            device,
            others is { } any ? new OtherLogins(any) : null,
            new UnlinkLinks(linked ? ["corp"] : []),
            password,
            methods
        );

        await RemoveLastPasskeyAsync(host, device, caller, removed);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData(false, false)]
    public async Task AHostWithoutLinksIsAskedOnlyThroughThePort(
        bool? others,
        bool removed
    )
    {
        await using var host = new HttpFixture();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await StartLastWayAsync(
            host,
            device,
            others is { } any ? new OtherLogins(any) : null
        );

        await RemoveLastPasskeyAsync(host, device, caller, removed);
    }

    // Email links answer MethodUnavailable without Primary among the strong
    // methods, so there they are no reason to skip the question.
    [Fact]
    public async Task EmailLinksThatCannotSignInDoNotSkipTheQuestion()
    {
        await using var host = new HttpFixture();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await StartLastWayAsync(
            host,
            device,
            links: new UnlinkLinks([]),
            methods: DefaultLogin | LoginMethods.EmailLink
        );
        host
            .App.Services.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >()
            .Value.Methods &= ~StrongAuthenticationMethods.Primary;
        caller = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );

        await RemoveLastPasskeyAsync(host, device, caller, removed: false);
    }

    [Fact]
    public async Task ThePortIsAskedForTheLastPasskeyAndAboutThePersonAlone()
    {
        await using var host = new HttpFixture();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        var others = new OtherLogins(true);
        Caller caller = await StartLastWayAsync(host, device, others);
        AuthenticationAccount account = await AccountAsync(host);
        Assert.True(
            await host.State.Base.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Passkeys = account.Passkeys.Add(
                            account.Passkeys[0] with
                            {
                                Id = "c2Vjb25k",
                            }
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

        using HttpResponseMessage first = await DeleteSteppedUpAsync(
            caller,
            device,
            Identity + "/factors/c2Vjb25k"
        );
        Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        Assert.Empty(others.Asked);

        await RemoveLastPasskeyAsync(host, device, caller, removed: true);
        Assert.Equal([host.State.Base.Subject], others.Asked);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailingPortOrLinksStoreChangesNothing(bool links)
    {
        await using var host = new HttpFixture();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        var linked = new UnlinkLinks(["corp"]);
        Caller caller = await StartLastWayAsync(
            host,
            device,
            links ? new OtherLogins(true) : new OtherLogins(null),
            links ? new BrokenLinks() : linked,
            methods: LoginMethods.Password
        );
        AuthenticationAccount before = await AccountAsync(host);
        if (!links)
        {
            // The passkey login is off, so the unlink asks the port.
            await Assert.ThrowsAsync<TimeoutException>(() =>
                DeleteSteppedUpAsync(
                    caller,
                    device,
                    Identity + "/login-providers/corp"
                )
            );
            Assert.Equal(["corp"], linked.Linked);
            linked.Linked.Clear();
        }
        host
            .App.Services.GetRequiredService<
                IOptions<TasselliIdentityOptions>
            >()
            .Value.LoginMethods = DefaultLogin;

        await Assert.ThrowsAsync<TimeoutException>(() =>
            DeleteSteppedUpAsync(
                caller,
                device,
                Identity + "/factors/" + before.Passkeys[0].Id
            )
        );

        AuthenticationAccount after = await AccountAsync(host);
        Assert.Equal(before.CredentialVersion, after.CredentialVersion);
        Assert.Single(after.Passkeys);
    }

    [Theory]
    // Without the port the unlink counts what is stored.
    [InlineData(null, false, true, LoginMethods.Password, true)]
    [InlineData(null, true, false, LoginMethods.Passkey, true)]
    [InlineData(null, false, false, DefaultLogin, false)]
    // With it, what is stored and on.
    [InlineData(false, false, true, DefaultLogin, true)]
    [InlineData(false, false, true, LoginMethods.Password, false)]
    [InlineData(false, true, false, DefaultLogin, true)]
    [InlineData(false, true, false, LoginMethods.Passkey, false)]
    [InlineData(false, false, false, DefaultLogin, false)]
    [InlineData(true, false, false, DefaultLogin, true)]
    public async Task TheLastLinkGoesWhenAnotherWayInRemains(
        bool? others,
        bool password,
        bool passkey,
        LoginMethods methods,
        bool removed
    )
    {
        await using var host = new HttpFixture();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        var links = new UnlinkLinks(["corp"]);
        Caller caller = await StartLastWayAsync(
            host,
            device,
            others is { } any ? new OtherLogins(any) : null,
            links,
            password,
            methods,
            passkey: passkey
        );

        HttpResponseMessage response = await DeleteSteppedUpAsync(
            caller,
            device,
            Identity + "/login-providers/corp",
            passkey
        );

        if (removed)
        {
            using (response)
            {
                Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            }
        }
        else
        {
            Assert.Equal(
                "Authentication.LastLoginMethod",
                await EnvelopeAsync(response, HttpStatusCode.Conflict)
            );
        }
        Assert.Equal([!removed], links.KeepAtLeastOne);
        Assert.Equal(removed ? [] : ["corp"], links.Linked);
    }

    // A host with the ports given and a signed-in person who holds one
    // passkey.
    private static async Task<Caller> StartLastWayAsync(
        HttpFixture host,
        PasskeyTests.SoftwareAuthenticator device,
        IOtherLoginMethods? others = null,
        ILoginProviderLinks? links = null,
        bool password = false,
        LoginMethods methods = DefaultLogin,
        SessionProfile profile = SessionProfile.Native,
        bool passkey = true
    )
    {
        var passwords = new MemoryPasswords();
        if (password)
        {
            passwords.Set(host.State.Base.Subject, StoredPassword);
        }
        await StartIdentityAsync(
            host,
            Admitted(host),
            options => options.LoginMethods = methods,
            more: services =>
            {
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                if (others is not null)
                {
                    services.AddSingleton(others);
                }
                if (links is not null)
                {
                    services.AddSingleton(links);
                }
            },
            map: app =>
            {
                if (links is not null)
                {
                    app.MapTasselliLoginProviders();
                }
            }
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        if (passkey)
        {
            await EnrollPasskeyAsync(caller, device);
        }
        return caller;
    }

    // A DELETE with a new step-up of the passkey, or with the session alone.
    private static async Task<HttpResponseMessage> DeleteSteppedUpAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device,
        string path,
        bool passkey = true
    ) =>
        passkey
            ? await caller.DeleteAsync(
                path,
                (StepUpHeader, await PasskeyStepUpAsync(caller, device))
            )
            : await caller.DeleteAsync(path);

    private static async Task RemoveLastPasskeyAsync(
        HttpFixture host,
        PasskeyTests.SoftwareAuthenticator device,
        Caller caller,
        bool removed
    )
    {
        string id = Assert.Single((await AccountAsync(host)).Passkeys).Id;
        HttpResponseMessage response = await DeleteSteppedUpAsync(
            caller,
            device,
            Identity + "/factors/" + id
        );
        if (removed)
        {
            using (response)
            {
                Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            }
            Assert.Empty((await AccountAsync(host)).Passkeys);
            return;
        }
        Assert.Equal(
            "Authentication.LastLoginMethod",
            await EnvelopeAsync(response, HttpStatusCode.Conflict)
        );
        Assert.Single((await AccountAsync(host)).Passkeys);
    }

    // Null fails, as a port whose database does not answer.
    private sealed class OtherLogins(bool? any) : IOtherLoginMethods
    {
        public List<AuthenticationSubject> Asked { get; } = [];

        public Task<bool> AnyAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        )
        {
            Asked.Add(subject);
            return Task.FromResult(any ?? throw new TimeoutException());
        }
    }

    private sealed class BrokenLinks : ILoginProviderLinks
    {
        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => throw new TimeoutException();
    }
}
