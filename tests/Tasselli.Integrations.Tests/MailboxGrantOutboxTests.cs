using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

// Queued mail of a mailbox whose stored consent ended (RFC 0022), through the
// registrations a host makes. Only the network of the provider is replaced.
public sealed class MailboxGrantOutboxTests
{
    private const string Mailbox = "box";
    private const string Held =
        "Held; attempt=kept; failure=AuthenticationRequired";
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(15);

    [Fact]
    public async Task MailOfAnErasedMailboxWaitsUntilSomebodyConnectsIt()
    {
        await using Bench bench = await Bench.StartAsync();
        await bench.ConnectAsync("first");
        ISubjectErasureParticipant erasure =
            bench.Provider.GetRequiredService<ISubjectErasureParticipant>();
        await erasure.EraseAsync(
            new(new(MailboxGrantFixture.Ada, "operator"), bench.Clock.Now),
            default
        );
        await bench.QueueAsync();
        for (int tries = 0; tries < 3; tries++)
        {
            await bench.DispatchAsync();
            await bench.HeldAsync();
            bench.Clock.Advance(Interval);
        }
        Assert.Empty(bench.Network.Tokens);

        await bench.ConnectAsync(
            "second",
            "account-2",
            MailboxGrantFixture.Bob
        );
        await bench.DispatchAsync();
        Assert.Equal(MailOutboxState.Accepted, (await bench.RowAsync()).State);
        Assert.Equal(["second"], bench.Network.Tokens);
        Assert.Equal(1, bench.Sent);
    }

    [Fact]
    public async Task MailOfAnEndedConsentWaitsThreeDaysAndThenFails()
    {
        await using Bench bench = await Bench.StartAsync();
        await bench.ConnectAsync("first");
        bench.Network.Refusal = "invalid_grant";
        await bench.QueueAsync();
        DateTimeOffset ended = bench.Clock.Now;
        await bench.DispatchAsync();
        await bench.HeldAsync();
        Assert.Equal(["box  microsoft-mail Ended"], await bench.NotesAsync());

        bench.Clock.Now = ended.AddDays(3).AddTicks(-1);
        await bench.DispatchAsync();
        await bench.HeldAsync();
        bench.Clock.Advance(Interval);
        await bench.DispatchAsync();
        MailOutboxRecord row = await bench.RowAsync();
        Assert.Equal(MailOutboxState.Failed, row.State);
        Assert.Equal(MailFailure.AuthenticationRequired, row.LastFailure);
        Assert.Null(row.Payload);
        // The provider was asked once, for the end.
        Assert.Equal(["first"], bench.Network.Tokens);
        Assert.Equal(0, bench.Sent);
    }

    [Fact]
    public async Task AReconnectionReleasesTheMailOfAnEndedConsent()
    {
        await using Bench bench = await Bench.StartAsync();
        await bench.ConnectAsync("first");
        bench.Network.Refusal = "invalid_grant";
        await bench.QueueAsync();
        await bench.DispatchAsync();
        await bench.HeldAsync();

        bench.Network.Refusal = null;
        bench.Clock.Advance(TimeSpan.FromDays(2));
        await bench.ConnectAsync("second");
        await bench.DispatchAsync();
        Assert.Equal(MailOutboxState.Accepted, (await bench.RowAsync()).State);
        Assert.Equal(["first", "second"], bench.Network.Tokens);
        Assert.Equal(1, bench.Sent);
    }

    [Fact]
    public async Task AnObserverThatFailsAtTheEndLeavesNoUnknownOutcome()
    {
        await using Bench bench = await Bench.StartAsync(attempts: 2);
        await bench.ConnectAsync("first");
        bench.Network.Refusal = "invalid_grant";
        // Its own claim that the mail may have left does not count either.
        bench.Observer.Failure = () =>
            new MailSubmissionException(MailFailure.UnknownOutcome);
        await bench.QueueAsync();
        await bench.DispatchAsync();
        MailOutboxRecord row = await bench.RowAsync();
        Assert.Equal(MailOutboxState.Pending, row.State);
        Assert.Equal(MailFailure.Unavailable, row.LastFailure);
        Assert.Equal(0, row.UnknownAttempts);
        Assert.Null((await bench.GrantAsync()).EndedUtcTicks);
        Assert.Empty(await bench.NotesAsync());

        // The next try ends the consent, and the mail waits.
        bench.Observer.Failure = null;
        bench.Clock.Advance(TimeSpan.FromHours(1));
        await bench.DispatchAsync();
        Assert.Equal(Held, (await bench.RowAsync()).LastError);
        Assert.NotNull((await bench.GrantAsync()).EndedUtcTicks);
        Assert.Equal(["box  microsoft-mail Ended"], await bench.NotesAsync());
        Assert.Equal(0, bench.Sent);
    }

    private sealed class Bench : IAsyncDisposable
    {
        private readonly MailOutboxFixture _mail = new();
        private MailboxGrantFixture _grants = null!;
        private readonly Host _host = new();
        private WebApplication _server = null!;
        private ServiceProvider _provider = null!;
        private int _sent;

        public TestClock Clock => _grants.Clock;
        public PlayedObserver Observer => _grants.Observer;
        public IServiceProvider Provider => _provider;
        public ProviderNetwork Network { get; } = new();
        public int Sent => _sent;

        public static async Task<Bench> StartAsync(int attempts = 1)
        {
            var bench = new Bench
            {
                _grants = await MailboxGrantFixture.CreateAsync(false),
            };
            await bench._mail.InitializeAsync();
            await bench._mail.SeedTemplatesAsync();
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Logging.ClearProviders();
            bench._server = builder.Build();
            bench._server.MapFallback(context =>
            {
                Interlocked.Increment(ref bench._sent);
                context.Response.StatusCode = 202;
                return Task.CompletedTask;
            });
            await bench._server.StartAsync();
            bench._provider = bench._mail.Services(
                new RecordingTransport(),
                options => options.MaxAttempts = attempts,
                bench.Add
            );
            return bench;
        }

        public async Task ConnectAsync(
            string token,
            string account = "account-1",
            AuthenticationSubject? person = null
        )
        {
            await using MailboxGrantContext context = _grants.CreateDbContext();
            await _provider
                .GetRequiredService<IMailboxGrantWriter>()
                .SaveAsync(
                    _grants.Consent(
                        Mailbox,
                        account,
                        MailboxGrantFixture.Microsoft,
                        person,
                        token: token
                    ),
                    context
                );
            await context.SaveChangesAsync();
            _host.MailboxId = account;
        }

        public Task<MailEnqueueResult> QueueAsync() =>
            _provider
                .GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(
                    MailOutboxFixture.Item() with
                    {
                        Sender = Mailbox,
                    }
                );

        public async Task DispatchAsync() =>
            Assert.Equal(
                1,
                await _provider
                    .GetRequiredService<
                        MailOutboxDispatcher<MailOutboxContext>
                    >()
                    .DispatchOnceAsync()
            );

        public async Task HeldAsync()
        {
            MailOutboxRecord row = await RowAsync();
            Assert.Equal(MailOutboxState.Pending, row.State);
            Assert.Equal(Held, row.LastError);
            Assert.Equal(0, row.Attempts);
            Assert.Equal(Clock.Now.Add(Interval).UtcTicks, row.DueUtcTicks);
        }

        public async Task<MailOutboxRecord> RowAsync()
        {
            await using MailOutboxContext context = _mail.CreateDbContext();
            return await context.Set<MailOutboxRecord>().SingleAsync();
        }

        public async Task<MailboxGrantRecord> GrantAsync() =>
            (await _grants.GrantAsync(Mailbox))!;

        public Task<string[]> NotesAsync() => _grants.NotesAsync();

        public async ValueTask DisposeAsync()
        {
            await _provider.DisposeAsync();
            await _server.DisposeAsync();
            await _mail.DisposeAsync();
            await _grants.DisposeAsync();
            Network.Dispose();
        }

        private void Add(IServiceCollection services)
        {
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<ISecretProtector>(_grants.Protector);
            services.AddSingleton<IMailboxGrantObserver>(Observer);
            services.AddSingleton<IDbContextFactory<MailboxGrantContext>>(
                _grants
            );
            services.AddSingleton<IMailConnectionAuthority>(_host);
            services.AddSingleton<IOidcClientSecretSource, Secrets>();
            services.AddSingleton(_ => new FixedRevocationTransport(_ =>
                Network
            ));
            services.AddTasselliMailboxProviders(
                new OidcProvider(
                    MailboxGrantFixture.Microsoft,
                    OidcProviderProfile.Microsoft,
                    MailboxGrantFixture.Client,
                    new Uri("https://app.example.test"),
                    "organizations"
                )
            );
            // Wide, so a loaded machine never times a request out.
            services.AddTasselliMailboxTokens(options =>
                options.TimeoutMilliseconds = 60000
            );
            services.AddTasselliMailboxGrants<MailboxGrantContext>();
            services.AddTasselliGraphMail(options =>
            {
                options.ServiceRoot = new Uri(_server.Urls.Single() + "/v1.0/");
                options.AllowUnencryptedLoopback = true;
            });
        }
    }

    // The token endpoint of the provider: a new access token for each refresh
    // token, or a refusal.
    private sealed class ProviderNetwork : HttpMessageHandler
    {
        // The refresh tokens it was asked with.
        public ConcurrentQueue<string> Tokens { get; } = [];
        public string? Refusal { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            string body = await request.Content!.ReadAsStringAsync(
                cancellationToken
            );
            Tokens.Enqueue(
                body.Split('&')
                    .Single(pair =>
                        pair.StartsWith(
                            "refresh_token=",
                            StringComparison.Ordinal
                        )
                    )["refresh_token=".Length..]
            );
            return new(
                Refusal is null ? HttpStatusCode.OK : HttpStatusCode.BadRequest
            )
            {
                Content = new StringContent(
                    Refusal is { } code
                        ? $$"""{"error":"{{code}}"}"""
                        : """{"token_type":"Bearer","expires_in":3600,"access_token":"access"}"""
                ),
            };
        }
    }

    private sealed class Secrets : IOidcClientSecretSource
    {
        public Task<string> GetAsync(
            string providerId,
            CancellationToken cancellationToken
        ) => Task.FromResult("client-secret");
    }

    private sealed class Host : IMailConnectionAuthority
    {
        // The one of the consent, as a completion stores it.
        public string MailboxId { get; set; } = "account-1";

        public Task<MailConnection?> ResolveAsync(
            string connectionId,
            short? databaseIndex,
            MailCapability capability,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<MailConnection?>(
                new(
                    connectionId,
                    1,
                    MailProvider.MicrosoftGraph,
                    MailboxOwnership.User,
                    MailAuthentication.DelegatedOAuth,
                    MailboxId,
                    MailCapability.Send,
                    ["noreply@app.test"]
                )
            );

        public Task EnsureCurrentAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }
}
