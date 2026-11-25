using System.Collections.Concurrent;
using System.Collections.Immutable;
using Fabricators.Application.Security.ActionLimits;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.EntityFrameworkCore;
using Fabricators.Kernel.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

// LoginNetworkKeys returns, key by key, the network keys the password login,
// email link request and passkey login routes acquire for one partition.
public sealed class LoginNetworkKeysTests
{
    // LoginHost answers every request from 192.0.2.45.
    private const string Partition = "ip:192.0.2.45";

    [Fact]
    public async Task TheKeysEqualTheOnesTheLoginRoutesAcquire()
    {
        var recorded = new ConcurrentQueue<ActionLimitKey>();
        var mailer = new EmailLinkLoginTests.LinkMailer();
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
                options.LoginMethods |=
                    LoginMethods.EmailLink | LoginMethods.Passkey,
            services: services =>
            {
                services.AddSingleton<IEmailLinkLoginMailer>(mailer);
                services.AddSingleton<IPasskeyVerifier>(
                    new BeginOnlyPasskeys()
                );
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.Passkey
                );
                services.AddScoped<IAuthenticationAttemptLimiter>(
                    provider => new RecordingLimiter(
                        new EfAuthenticationAttemptLimiter<PasswordContext>(
                            provider.GetRequiredService<
                                IDbContextFactory<PasswordContext>
                            >(),
                            provider
                                .GetRequiredService<
                                    IOptions<ActionLimiterOptions>
                                >()
                                .Value
                        ),
                        recorded
                    )
                );
            }
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        using (
            HttpResponseMessage _ = await client.LoginAsync(
                password: "wrong passphrase"
            )
        ) { }
        using (
            HttpResponseMessage _ = await client.PostAsync(
                client.Path("/email-link"),
                new { login = LoginHostDefaults.Login }
            )
        ) { }
        using (
            HttpResponseMessage _ = await client.PostAsync(
                "/auth/identity/passkey-login/browser/begin",
                new { }
            )
        ) { }

        ImmutableArray<ActionLimitKey> keys = host
            .App.Services.GetRequiredService<LoginNetworkKeys>()
            .For(Partition);
        string[] names =
        [
            "password.network",
            "email-link.network",
            "passkey.login.network",
        ];
        Assert.Equal(names, keys.Select(key => key.Name));
        foreach (ActionLimitKey key in keys)
        {
            Assert.Contains(key, recorded);
        }

        // Acquiring them through the limiter lands on the rows the routes
        // wrote: no new row.
        int before = await RowsAsync(host);
        using (IServiceScope scope = host.App.Services.CreateScope())
        {
            Result acquired = await scope
                .ServiceProvider.GetRequiredService<IAuthenticationAttemptLimiter>()
                .TryAcquireAsync(keys, host.F.Clock.GetUtcNow(), default);
            Assert.True(acquired.IsSuccess);
        }
        Assert.Equal(before, await RowsAsync(host));
    }

    [Fact]
    public void AnAnonymousOrMissingPartitionHasNoKeys()
    {
        var keys = new LoginNetworkKeys(
            Options.Create(new PasswordCredentialOptions()),
            Options.Create(new FoundationIdentityOptions())
        );
        Assert.Empty(keys.For("anonymous"));
        Assert.Empty(keys.For(""));
        Assert.Equal(3, keys.For(Partition).Length);
    }

    private static async Task<int> RowsAsync(LoginHost host)
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        return await context.Set<ActionLimitRecord>().CountAsync();
    }

    // Answers a passkey login begin; nothing else is reached.
    private sealed class BeginOnlyPasskeys : IPasskeyVerifier
    {
        public Task<PasskeyOptions> CreateRegistrationAsync(
            AuthenticationAccount account,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<PasskeyCredential> VerifyRegistrationAsync(
            AuthenticationAccount account,
            string state,
            string credentialJson,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<PasskeyOptions> CreateAssertionAsync(
            string authority,
            AuthenticationAccount? account,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new PasskeyOptions("{\"challenge\":\"AAAA\"}", "state")
            );

        public Task<VerifiedPasskey> VerifyAssertionAsync(
            string authority,
            AuthenticationAccount? account,
            string state,
            string credentialJson,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class RecordingLimiter(
        IAuthenticationAttemptLimiter inner,
        ConcurrentQueue<ActionLimitKey> recorded
    ) : IAuthenticationAttemptLimiter
    {
        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            foreach (ActionLimitKey key in keys)
            {
                recorded.Enqueue(key);
            }
            return inner.TryAcquireAsync(keys, now, cancellationToken);
        }

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) => inner.ReleaseAsync(keys, acquiredAt, cancellationToken);
    }
}
