using System.Collections.Immutable;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

internal sealed class SessionFixture : IAsyncDisposable
{
    public StrongAuthenticationTests.AuthenticationFixture Base { get; }
    public SessionPrincipalSource Principals { get; }
    public InteractiveSessionService Sessions { get; }
    public StrongAuthenticationService Primary { get; }

    // access: see AuthenticationFixture.
    public SessionFixture(bool postgres = false, bool access = false)
    {
        Base = new(postgres, access);
        Base.Authority.Policy = Base.Authority.Policy with
        {
            Methods =
                Base.Authority.Policy.Methods
                | StrongAuthenticationMethods.Primary,
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        Principals = new(Base.Subject);
        Primary = Base.CreateService(
            StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Totp
        );
        Sessions = new(
            Base.Store,
            Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            Base.Clock
        );
    }

    public Task InitializeAsync() => Base.InitializeAsync();

    public SessionClient NewClient(
        SessionProfile profile = SessionProfile.Browser
    )
    {
        var client = new SessionClient(
            profile,
            profile == SessionProfile.Browser ? "browser" : "ios",
            AuthenticationRules.Token()
        );
        Base.Authority.Actor = Base.Authority.Actor with
        {
            SessionBinding = client.Binding,
        };
        return client;
    }

    public async Task<AuthenticationTicket> ProofAsync(SessionClient client)
    {
        Base.Authority.Actor = Base.Authority.Actor with
        {
            SessionBinding = client.Binding,
        };
        return await Primary.CompletePrimaryLoginAsync();
    }

    public async Task<SessionGrant> LoginAsync(
        SessionProfile profile = SessionProfile.Browser
    )
    {
        SessionClient client = NewClient(profile);
        AuthenticationTicket proof = await ProofAsync(client);
        return await Sessions.LoginAsync(
            Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client
        );
    }

    public SessionClient Client(SessionGrant grant) =>
        new(grant.Session.Profile, grant.Session.ClientId, grant.Binding);

    public ValueTask DisposeAsync() => Base.DisposeAsync();
}

internal sealed class SessionPrincipalSource(AuthenticationSubject subject)
    : ISessionPrincipalSource
{
    public bool Enabled { get; set; } = true;
    public ImmutableArray<string> Roles { get; set; } = ["member"];
    public SessionPolicy Policy { get; set; } =
        new(
            AuthenticationAssurance.Primary,
            StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Totp,
            TimeSpan.FromDays(30)
        );

    public SessionRestrictionPolicy? Restriction { get; set; }

    public Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject requested,
        string applicationId,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            Enabled && requested == subject
                ? new SessionPrincipal(subject, Roles, Policy)
                {
                    Restriction = Restriction,
                }
                : null
        );
}
