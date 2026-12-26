using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Tasselli.Mailing.Google;

namespace Tasselli.Integrations.Tests;

internal sealed record GmailUpload(
    string Mailbox,
    string Query,
    string Authorization,
    string ContentType,
    long? ContentLength,
    string Cookie,
    byte[] Body
);

/// <summary>Loopback Google token endpoint and Gmail media upload endpoint.</summary>
internal sealed class GoogleServer : IAsyncDisposable
{
    internal const string ClientEmail =
        "mailer@example-project.iam.gserviceaccount.com";
    internal const string KeyId = "0123456789abcdef0123456789abcdef01234567";
    internal const string Mailbox = "noreply@mail.example.com";
    private static readonly Lazy<string> SharedKey = new(() =>
    {
        using var key = RSA.Create(2048);
        return key.ExportPkcs8PrivateKeyPem();
    });
    private readonly WebApplication _app;
    private int _issued;

    public ConcurrentQueue<Dictionary<string, string>> TokenRequests { get; } =
        new();
    public ConcurrentQueue<GmailUpload> Uploads { get; } = new();
    public TaskCompletionSource TokenArrived { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource UploadArrived { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource? TokenHold { get; set; }
    public int TokenStatus { get; set; } = 200;
    public string? TokenErrorCode { get; set; }
    public string? TokenBody { get; set; }
    public bool TokenAbort { get; set; }
    public bool EchoForm { get; set; }
    public int ExpiresIn { get; set; } = 3599;
    public int SendStatus { get; set; } = 200;
    public string? SendBody { get; set; }
    public bool SendHold { get; set; }
    public bool SendAbort { get; set; }
    public string? Redirect { get; set; }

    // The account of every token; a send that names another mailbox is refused.
    public string? TokenOwner { get; set; }
    public Uri Root { get; }
    public Uri TokenEndpoint => new(Root, "token");
    public static string PrivateKeyPem => SharedKey.Value;

    private GoogleServer(WebApplication app, Uri root)
    {
        _app = app;
        Root = root;
    }

    public static async Task<GoogleServer> StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.WebHost.ConfigureKestrel(options =>
            options.Limits.MaxRequestBodySize = 64 * 1024 * 1024
        );
        builder.Logging.ClearProviders();
        WebApplication app = builder.Build();
        GoogleServer? server = null;
        app.MapPost("/token", context => server!.TokenAsync(context));
        app.MapPost(
            "/upload/gmail/v1/users/{mailbox}/messages/send",
            (string mailbox, HttpContext context) =>
                server!.UploadAsync(mailbox, context)
        );
        await app.StartAsync();
        server = new GoogleServer(app, new Uri(app.Urls.Single() + "/"));
        return server;
    }

    public GoogleServiceAccountOptions ServiceAccount() =>
        new()
        {
            TokenEndpoint = TokenEndpoint,
            AllowUnencryptedLoopback = true,
            ClientEmail = ClientEmail,
            PrivateKeyPem = PrivateKeyPem,
            PrivateKeyId = KeyId,
            // A wide limit, so a loaded machine never times out a token
            // request in a test that is not about timeouts.
            TimeoutMilliseconds = 60000,
        };

    public GoogleServiceAccountTokenSource Source(TimeProvider? clock = null) =>
        new(ServiceAccount(), Mailbox, clock ?? TimeProvider.System);

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }

    private async Task TokenAsync(HttpContext context)
    {
        IFormCollection form = await context.Request.ReadFormAsync(
            context.RequestAborted
        );
        TokenRequests.Enqueue(
            form.ToDictionary(
                pair => pair.Key,
                pair => pair.Value.ToString(),
                StringComparer.Ordinal
            )
        );
        TokenArrived.TrySetResult();
        if (TokenHold is { } hold)
        {
            await hold.Task.WaitAsync(context.RequestAborted);
        }
        if (TokenAbort)
        {
            context.Abort();
            return;
        }
        int issued = Interlocked.Increment(ref _issued);
        context.Response.StatusCode = TokenStatus;
        context.Response.ContentType = "application/json";
        context.Response.Headers.RetryAfter = "30";
        context.Response.Headers.SetCookie = "session=cookie-canary; Path=/";
        string echo = EchoForm
            ? " " + string.Join(' ', form.Select(pair => pair.Value))
            : "";
        await context.Response.WriteAsync(
            TokenBody
                ?? (
                    TokenStatus == 200
                        ? JsonSerializer.Serialize(
                            new Dictionary<string, object>
                            {
                                ["access_token"] = "google-token-" + issued,
                                ["expires_in"] = ExpiresIn,
                                ["token_type"] = "Bearer",
                            }
                        )
                        : JsonSerializer.Serialize(
                            new Dictionary<string, string?>
                            {
                                ["error"] = TokenErrorCode,
                                ["error_description"] =
                                    "description-canary" + echo,
                            }
                        )
                ),
            context.RequestAborted
        );
    }

    private async Task UploadAsync(string mailbox, HttpContext context)
    {
        using var body = new MemoryStream();
        await context.Request.Body.CopyToAsync(body, context.RequestAborted);
        Uploads.Enqueue(
            new(
                mailbox,
                context.Request.QueryString.Value ?? "",
                context.Request.Headers.Authorization.ToString(),
                context.Request.ContentType ?? "",
                context.Request.ContentLength,
                context.Request.Headers.Cookie.ToString(),
                body.ToArray()
            )
        );
        UploadArrived.TrySetResult();
        if (SendAbort)
        {
            context.Abort();
            return;
        }
        if (SendHold)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted);
        }
        if (TokenOwner is { } owner && owner != mailbox)
        {
            context.Response.StatusCode = 403;
            return;
        }
        context.Response.StatusCode = SendStatus;
        context.Response.ContentType = "application/json";
        context.Response.Headers.RetryAfter = "30";
        if (Redirect is not null)
        {
            context.Response.Headers.Location = Redirect;
        }
        await context.Response.WriteAsync(
            SendBody
                ?? (
                    SendStatus == 200
                        ? "{\"id\":\"18c2f0a1b2c3d4e5\",\"threadId\":\"18c2f0a1b2c3d4e5\",\"labelIds\":[\"SENT\"]}"
                        : "sensitive-provider-body-canary"
                ),
            context.RequestAborted
        );
    }
}
