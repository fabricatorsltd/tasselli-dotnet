using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.Google;

namespace Tasselli.Integrations.Tests;

public sealed class GmailOutboxTests
{
    private const string Mailbox = "ada.person@app.test";
    private const string ConnectionId = "gmail-connection-canary";

    [Fact]
    public async Task AQueuedMailLeavesFromAGmailConnectionAfterARefusedToken()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendStatus = 401;
        var measured = new ConcurrentQueue<string>();
        using MeterListener listener = Listen(measured);
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            extra: services =>
            {
                services.AddSingleton<IMailConnectionAuthority, Host>();
                services.AddSingleton<IMailAccessTokenSource>(
                    new Tokens(fixture.Clock)
                );
                services.AddTasselliConnectedGmail(options =>
                {
                    options.ServiceRoot = server.Root;
                    options.AllowUnencryptedLoopback = true;
                });
            }
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Sender = ConnectionId,
                    From = Mailbox,
                }
            );
        MailOutboxDispatcher<MailOutboxContext> dispatcher =
            provider.GetRequiredService<
                MailOutboxDispatcher<MailOutboxContext>
            >();
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        server.SendStatus = 200;
        fixture.Clock.Now = fixture.Clock.Now.AddHours(1);
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Accepted,
            (await context.Set<MailOutboxRecord>().SingleAsync()).State
        );
        List<MailDeliveryLogRecord> log = await context
            .Set<MailDeliveryLogRecord>()
            .ToListAsync();
        Assert.Equal(
            MailFailure.AuthenticationRequired,
            Assert
                .Single(log, row => row.Status == MailDeliveryStatus.Failed)
                .Failure
        );
        Assert.Equal(
            "18c2f0a1b2c3d4e5",
            Assert
                .Single(log, row => row.Status == MailDeliveryStatus.Accepted)
                .ProviderMessageId
        );
        Assert.All(log, row =>
            Assert.Equal(MailTransportNames.Gmail, row.Transport)
        );
        Assert.Equal(
            ["Bearer token-1", "Bearer token-2"],
            server.Uploads.Select(upload => upload.Authorization)
        );
        Assert.All(server.Uploads, upload =>
        {
            Assert.Equal(Mailbox, upload.Mailbox);
            Assert.Contains("Hello Ada", Encoding.ASCII.GetString(upload.Body));
        });
        Assert.NotEmpty(measured);
        Assert.All(measured, tags =>
        {
            Assert.DoesNotContain(Mailbox, tags);
            Assert.DoesNotContain(ConnectionId, tags);
        });
    }

    private static MeterListener Listen(ConcurrentQueue<string> measured)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, self) =>
            {
                if (instrument.Meter.Name == "Tasselli.Mailing")
                {
                    self.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) =>
                measured.Enqueue(
                    instrument.Name + " " + string.Join(' ', tags.ToArray())
                )
        );
        listener.Start();
        return listener;
    }

    private sealed class Host : IMailConnectionAuthority
    {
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
                    MailProvider.Gmail,
                    MailboxOwnership.User,
                    MailAuthentication.DelegatedOAuth,
                    Mailbox,
                    MailCapability.Send,
                    [Mailbox]
                )
                {
                    DatabaseIndex = databaseIndex,
                }
            );

        public Task EnsureCurrentAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class Tokens(TimeProvider clock)
        : IMailAccessTokenSource,
            IRefusedTokenSource
    {
        private MailAccessToken? _token;
        private int _issued;

        public Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                _token ??= new(
                    connection.Id,
                    connection.DatabaseIndex,
                    connection.Revision,
                    audience,
                    clock.GetUtcNow().AddDays(1),
                    "token-" + ++_issued
                )
            );

        public void Invalidate(MailAccessToken token)
        {
            if (ReferenceEquals(token, _token))
            {
                _token = null;
            }
        }
    }
}
