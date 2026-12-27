using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class GraphTokenOutboxTests
{
    private const string ClientId = "11111111-2222-3333-4444-555555555555";

    [Theory]
    [InlineData("authority throws", MailFailure.Unavailable)]
    [InlineData("authority hangs", MailFailure.Unavailable)]
    [InlineData("throws", MailFailure.Unavailable)]
    [InlineData("throws unknown", MailFailure.Unavailable)]
    [InlineData("hangs", MailFailure.Unavailable)]
    [InlineData("caller stops", MailFailure.Unavailable)]
    [InlineData("forgotten", MailFailure.Unavailable)]
    [InlineData("null", MailFailure.AuthenticationRequired)]
    [InlineData("invalid", MailFailure.InvalidConfiguration)]
    [InlineData("full", MailFailure.Throttled)]
    [InlineData("401 invalid_client", MailFailure.AuthenticationRequired)]
    [InlineData("400 invalid_request", MailFailure.InvalidConfiguration)]
    [InlineData("429 slow_down", MailFailure.Throttled)]
    [InlineData("503 busy", MailFailure.Unavailable)]
    public async Task ATokenFailureIsNeverAnUnknownOutcome(
        string cause,
        MailFailure expected
    )
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        await using WebApplication server = await StartServerAsync(cause);
        var root = new Uri(server.Urls.Single() + "/");
        var port = new Port(cause);
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            options => options.SubmitTimeout = TimeSpan.FromSeconds(5),
            services =>
            {
                services.AddSingleton(port);
                services.AddSingleton<IMailConnectionAuthority, Authority>();
                services.AddTasselliGraphMail(options =>
                {
                    options.ServiceRoot = new(root, "v1.0/");
                    options.AllowUnencryptedLoopback = true;
                });
                services.AddTasselliGraphConnectionTokens<ScopedPort>(options =>
                {
                    options.Authority = root;
                    options.AllowUnencryptedLoopback = true;
                    options.MaximumConnections = 1;
                    options.TimeoutMilliseconds =
                        cause == "hangs" ? 1000 : 60000;
                });
            }
        );
        port.Forget = () =>
            provider
                .GetRequiredService<GraphConnectionTokenCache>()
                .Forget(null, "mailbox");
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        Task<MailAccessToken>? other =
            cause == "full"
                ? scope
                    .ServiceProvider.GetRequiredService<IMailAccessTokenSource>()
                    .GetAsync(
                        Authority.Connection("other"),
                        MailTokenAudience.MicrosoftGraph,
                        default
                    )
                : null;
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Sender = "mailbox",
                }
            );
        Assert.Equal(
            1,
            await provider
                .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
                .DispatchOnceAsync()
        );
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailOutboxRecord row = await context
            .Set<MailOutboxRecord>()
            .SingleAsync();
        Assert.Contains(
            row.State,
            new[] { MailOutboxState.Pending, MailOutboxState.Failed }
        );
        Assert.Equal(0, row.UnknownAttempts);
        MailDeliveryLogRecord log = await context
            .Set<MailDeliveryLogRecord>()
            .SingleAsync();
        Assert.Equal(expected, log.Failure);
        Assert.NotEqual(MailDeliveryStatus.UnknownOutcome, log.Status);
        port.Release.SetResult();
        if (other is not null)
        {
            await Assert.ThrowsAsync<MailSubmissionException>(() => other);
        }
    }

    // Also at the last attempt, the one after which nobody looks again.
    [Theory]
    [InlineData("authority throws", 1, MailOutboxState.Failed)]
    [InlineData("throws", 1, MailOutboxState.Failed)]
    [InlineData("throws", 5, MailOutboxState.Pending)]
    public async Task TheLogNamesTheErrorOfTheHost(
        string cause,
        int maxAttempts,
        MailOutboxState expected
    )
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        using var lines = new OutboxLogLines();
        await using ServiceProvider provider = fixture.Services(
            new RecordingTransport(),
            options => options.MaxAttempts = maxAttempts,
            services =>
            {
                services.AddLogging(logging => logging.AddProvider(lines));
                services.AddSingleton(new Port(cause));
                services.AddSingleton<IMailConnectionAuthority, Authority>();
                services.AddTasselliGraphMail();
                services.AddTasselliGraphConnectionTokens<ScopedPort>();
            }
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item() with
                {
                    Sender = "mailbox",
                }
            );

        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();

        string line = Assert.Single(lines.Warnings);
        Assert.Contains($" ended {expected} ", line);
        Assert.EndsWith(" after InvalidOperationException.", line);
        Assert.DoesNotContain("canary", line);
    }

    // Every cause that reaches it is an error of the token endpoint.
    private static async Task<WebApplication> StartServerAsync(string cause)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        WebApplication app = builder.Build();
        app.MapFallback(async context =>
        {
            string[] parts = cause.Split(' ');
            context.Response.StatusCode = int.TryParse(parts[0], out int status)
                ? status
                : 500;
            await context.Response.WriteAsJsonAsync(
                new Dictionary<string, string> { ["error"] = parts[^1] }
            );
        });
        await app.StartAsync();
        return app;
    }

    private sealed class Authority(Port port) : IMailConnectionAuthority
    {
        public static MailConnection Connection(string id) =>
            new(
                id,
                1,
                MailProvider.MicrosoftGraph,
                MailboxOwnership.Service,
                MailAuthentication.ApplicationOAuth,
                "noreply@app.test",
                MailCapability.Send,
                ["noreply@app.test"]
            );

        public async Task<MailConnection?> ResolveAsync(
            string connectionId,
            short? databaseIndex,
            MailCapability capability,
            CancellationToken cancellationToken
        )
        {
            await port.AnswerAsync(cancellationToken);
            return Connection(connectionId);
        }

        public Task EnsureCurrentAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class Port(string cause)
    {
        public TaskCompletionSource Release { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Action? Forget { get; set; }

        // The database of the host, asked for the connection.
        public Task AnswerAsync(CancellationToken cancellationToken) =>
            cause switch
            {
                "authority throws" => throw new InvalidOperationException(
                    "canary"
                ),
                "authority hangs" => Release.Task.WaitAsync(cancellationToken),
                _ => Task.CompletedTask,
            };

        public async Task<GraphApplicationCredential?> OpenAsync()
        {
            switch (cause)
            {
                case "throws":
                    throw new InvalidOperationException("canary");
                case "throws unknown":
                    throw new MailSubmissionException(
                        MailFailure.UnknownOutcome
                    );
                case "hangs" or "caller stops" or "full":
                    await Release.Task;
                    return null;
                case "forgotten":
                    Forget!();
                    return null;
                case "null":
                    return null;
            }
            return GraphApplicationCredential.FromSecret(
                cause == "invalid" ? "common" : "contoso.onmicrosoft.com",
                ClientId,
                "fixture-secret"
            );
        }
    }

    private sealed class ScopedPort(Port port) : IGraphConnectionCredentials
    {
        public Task<GraphApplicationCredential?> OpenAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        ) => port.OpenAsync();
    }
}
