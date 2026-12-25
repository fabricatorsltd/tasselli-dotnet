using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0027: a look refuses what the redeem refuses, and writes nothing.
public sealed partial class LoginContinuationTests
{
    [Fact]
    public Task ALookReadsTheRegistrationAndWritesNothingOnSqlite() =>
        LookAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ALookReadsTheRegistrationAndWritesNothingOnPostgres() =>
        LookAsync(true);

    [Fact]
    public Task ALookIsRefusedWhereTheRedeemIsOnSqlite() =>
        RefusedLookAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ALookIsRefusedWhereTheRedeemIsOnPostgres() =>
        RefusedLookAsync(true);

    [Fact]
    public Task LooksNeverMakeARedeemFailOnSqlite() =>
        ConcurrentLooksAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task LooksNeverMakeARedeemFailOnPostgres() =>
        ConcurrentLooksAsync(true);

    private static async Task LookAsync(bool postgres)
    {
        var commands = new CommandTexts();
        await using var f = new PasswordFixture(
            postgres,
            interceptors: [commands]
        );
        await f.InitializeAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        OidcExternalIdentity identity = Registrant(f);
        (string handle, DateTimeOffset expires) = await RegisterAsync(
            h,
            identity,
            client
        );
        LoginContinuationRecord before = await RowAsync(f, handle);
        commands.Texts.Clear();

        for (int i = 0; i < 2; i++)
        {
            (OidcExternalIdentity seen, DateTimeOffset expiresAt) =
                await h.Flow.PeekRegistrationAsync(handle, client, default);
            Assert.Equal(identity, seen);
            Assert.Equal(expires, expiresAt);
            // One read and nothing else: no row, counter or audit entry.
            Assert.StartsWith(
                "SELECT",
                Assert.Single(commands.Texts),
                StringComparison.OrdinalIgnoreCase
            );
            commands.Texts.Clear();
            f.Clock.Advance(TimeSpan.FromMinutes(1));
        }

        Assert.Equivalent(before, await RowAsync(f, handle), strict: true);
        Assert.Equal(
            identity,
            await h.Flow.RedeemRegistrationAsync(handle, client, default)
        );
    }

    private static async Task RefusedLookAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        Task RefusedAsync(
            string? handle,
            SessionClient? by = null,
            Harness? through = null
        ) =>
            AssertInvalidProofAsync(() =>
                (through ?? h).Flow.PeekRegistrationAsync(
                    handle!,
                    by ?? client,
                    default
                )
            );
        (string handle, DateTimeOffset expires) = await RegisterAsync(
            h,
            Registrant(f),
            client
        );
        (string other, _) = await RegisterAsync(h, Registrant(f), client);
        LoginContinuationRecord before = await RowAsync(f, handle);

        // Not this handle, not this client, not this application.
        await RefusedAsync(null);
        await RefusedAsync("");
        await RefusedAsync(handle[..^1]);
        await RefusedAsync(handle.Split('.')[0] + "." + other.Split('.')[1]);
        await RefusedAsync(handle, PasswordFixture.NewClient());
        await RefusedAsync(
            handle,
            through: new Harness(f, applicationId: "other-product")
        );
        Assert.Equivalent(before, await RowAsync(f, handle), strict: true);

        // Reserved by a redeem that died before it consumed the row.
        Assert.NotNull(
            await h.Store.TryReserveAttemptAsync(
                before.Id,
                before.Version,
                "registration",
                null,
                f.Clock.GetUtcNow(),
                1,
                default
            )
        );
        Assert.Null((await h.FindAsync(handle)).ConsumedAt);
        await RefusedAsync(handle);
        await AssertInvalidProofAsync(() =>
            h.Flow.RedeemRegistrationAsync(handle, client, default)
        );

        // Spent.
        (string spent, _) = await RegisterAsync(h, Registrant(f), client);
        await h.Flow.RedeemRegistrationAsync(spent, client, default);
        await RefusedAsync(spent);
        await RefusedAsync(spent, PasswordFixture.NewClient());

        // Usable until the last tick before the expiry.
        f.Clock.Advance(expires - f.Clock.GetUtcNow() - TimeSpan.FromTicks(1));
        await h.Flow.PeekRegistrationAsync(other, client, default);
        f.Clock.Advance(TimeSpan.FromTicks(1));
        await RefusedAsync(other);
        await AssertInvalidProofAsync(() =>
            h.Flow.RedeemRegistrationAsync(other, client, default)
        );
    }

    private static async Task ConcurrentLooksAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        OidcExternalIdentity identity = Registrant(f);
        for (int round = 0; round < 5; round++)
        {
            (string handle, _) = await RegisterAsync(h, identity, client);
            async Task<OidcExternalIdentity?> LookAsync()
            {
                try
                {
                    return (
                        await h.Flow.PeekRegistrationAsync(
                            handle,
                            client,
                            default
                        )
                    ).Identity;
                }
                catch (StrongAuthenticationException error)
                    when (error.Code == "Authentication.InvalidProof")
                {
                    // The redeem came first.
                    return null;
                }
            }

            Task<OidcExternalIdentity?>[] before =
            [
                .. Enumerable.Range(0, 10).Select(_ => Task.Run(LookAsync)),
            ];
            Task<OidcExternalIdentity> redeem = Task.Run(() =>
                h.Flow.RedeemRegistrationAsync(handle, client, default)
            );
            Task<OidcExternalIdentity?>[] after =
            [
                .. Enumerable.Range(0, 10).Select(_ => Task.Run(LookAsync)),
            ];

            Assert.Equal(identity, await redeem);
            foreach (
                OidcExternalIdentity? seen in await Task.WhenAll([
                    .. before,
                    .. after,
                ])
            )
            {
                Assert.True(seen is null || seen == identity);
            }
        }
    }

    private static Task<(
        string Handle,
        DateTimeOffset ExpiresAt
    )> RegisterAsync(
        Harness h,
        OidcExternalIdentity identity,
        SessionClient client
    ) =>
        h.Flow.StartRegistrationAsync(
            identity,
            AuthenticationRules.Hash(client.Binding),
            default
        );

    // Every optional value set, for a runtime provider.
    private static OidcExternalIdentity Registrant(PasswordFixture f)
    {
        var account = new ExternalAccountNamespace(
            ExternalLoginProtocol.OpenIdConnect,
            "oidc",
            "tenant-a",
            "same",
            "client-tenant-a"
        );
        return new(
            account.LinkProviderId,
            "https://issuer.example.test",
            "external-subject",
            "owner@example.test",
            true,
            f.Clock.GetUtcNow(),
            f.Clock.GetUtcNow()
        )
        {
            DisplayName = "Owner Example",
            PictureUrl = new Uri("https://images.example.test/owner.png"),
            EmailDomainOwnerVerified = true,
            IsPrivateEmail = false,
            ExternalAccount = account,
        };
    }

    private static async Task<LoginContinuationRecord> RowAsync(
        PasswordFixture f,
        string handle
    )
    {
        Assert.True(OneTimeIntentService.TryParse(handle, out Guid id, out _));
        await using PasswordContext context = f.Factory.CreateDbContext();
        return await context
            .Set<LoginContinuationRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.Id == id);
    }

    // The text of every command, reads and writes alike.
    private sealed class CommandTexts : DbCommandInterceptor
    {
        public ConcurrentQueue<string> Texts { get; } = [];

        public override DbCommand CommandInitialized(
            CommandEndEventData eventData,
            DbCommand result
        )
        {
            Texts.Enqueue(result.CommandText.TrimStart());
            return base.CommandInitialized(eventData, result);
        }
    }
}
