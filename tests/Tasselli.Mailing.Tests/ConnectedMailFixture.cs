using System.Collections.Concurrent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

internal sealed class MailAuthority
    : IMailConnectionAuthority,
        IMailAccessTokenSource,
        ISmtpConnectionSettingsSource
{
    public MailConnection Connection { get; set; } =
        new(
            "fixture",
            1,
            MailProvider.MicrosoftGraph,
            MailboxOwnership.Service,
            MailAuthentication.ApplicationOAuth,
            "mailbox@example.test",
            MailCapability.Send,
            ["sender@example.test"]
        );
    public bool Active { get; set; } = true;
    public Action? OnToken { get; set; }

    // Called with "resolve", "check 1", "check 2" and so on, or "settings".
    public Action<string>? OnHost { get; set; }
    public Func<MailAccessToken>? Token { get; set; }

    // A source that breaks its contract.
    public bool NullToken { get; set; }
    public SmtpConnectionSettings Smtp { get; set; } = new(new SmtpOptions());
    public int Rechecks { get; private set; }
    public MailTokenAudience? RequestedAudience { get; private set; }

    public Task<MailConnection?> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        OnHost?.Invoke("resolve");
        return Task.FromResult(
            Active
            && connectionId == Connection.Id
            && databaseIndex == Connection.DatabaseIndex
            && Connection.Capabilities.HasFlag(capability)
                ? Connection
                : null
        );
    }

    public Task EnsureCurrentAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        Rechecks++;
        OnHost?.Invoke("check " + Rechecks);
        if (
            !Active
            || connection != Connection
            || !connection.Capabilities.HasFlag(capability)
        )
        {
            throw new MailSubmissionException(MailFailure.Unavailable);
        }
        return Task.CompletedTask;
    }

    public Task<MailAccessToken> GetAsync(
        MailConnection connection,
        MailTokenAudience audience,
        CancellationToken cancellationToken
    )
    {
        RequestedAudience = audience;
        OnToken?.Invoke();
        return Task.FromResult(
            NullToken
                ? null!
                : Token?.Invoke()
                    ?? new MailAccessToken(
                        connection.Id,
                        connection.DatabaseIndex,
                        connection.Revision,
                        audience,
                        DateTimeOffset.UtcNow.AddMinutes(5),
                        "runtime-token-canary"
                    )
        );
    }

    public Task<SmtpConnectionSettings> ResolveAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        OnHost?.Invoke("settings");
        return Task.FromResult(Smtp);
    }
}

internal sealed class GraphServer : IAsyncDisposable
{
    private readonly WebApplication _app;

    public ConcurrentQueue<(
        string Path,
        string Authorization,
        string ContentType,
        string Mime
    )> Requests { get; } = new();
    public TaskCompletionSource Arrived { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    public int Status { get; set; } = 202;
    public bool Abort { get; set; }
    public bool Hold { get; set; }
    public string? Redirect { get; set; }
    public string? ErrorBody { get; set; }
    public Uri Root => new(_app.Urls.Single() + "/v1.0/");

    private GraphServer(WebApplication app) => _app = app;

    public static async Task<GraphServer> StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        var server = new GraphServer(builder.Build());
        server._app.MapPost(
            "/v1.0/users/{mailbox}/sendMail",
            async (string mailbox, HttpContext context) =>
            {
                using var reader = new StreamReader(context.Request.Body);
                string body = await reader.ReadToEndAsync(
                    context.RequestAborted
                );
                server.Requests.Enqueue(
                    (
                        mailbox,
                        context.Request.Headers.Authorization.ToString(),
                        context.Request.ContentType!,
                        body
                    )
                );
                server.Arrived.TrySetResult();
                if (server.Abort)
                {
                    context.Abort();
                    return;
                }
                if (server.Hold)
                {
                    await Task.Delay(
                        Timeout.InfiniteTimeSpan,
                        context.RequestAborted
                    );
                }
                context.Response.StatusCode = server.Status;
                context.Response.Headers.RequestId =
                    "acfe1588-7469-4b15-97c2-fbe205eb8b83";
                context.Response.Headers.RetryAfter = "30";
                if (server.Redirect is not null)
                {
                    context.Response.Headers.Location = server.Redirect;
                }
                if (server.Status != 202)
                {
                    await context.Response.WriteAsync(
                        server.ErrorBody ?? "sensitive-provider-body-canary",
                        context.RequestAborted
                    );
                }
            }
        );
        await server._app.StartAsync();
        return server;
    }

    public GraphMailTransport Transport(MailAuthority authority) =>
        new(
            Options.Create(
                new GraphMailOptions
                {
                    ServiceRoot = Root,
                    AllowUnencryptedLoopback = true,
                }
            ),
            authority,
            authority,
            TimeProvider.System
        );

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}
