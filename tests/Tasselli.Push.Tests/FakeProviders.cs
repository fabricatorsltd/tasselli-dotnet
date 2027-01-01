using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;

namespace Tasselli.Push.Tests;

internal sealed record Received(
    string Protocol,
    string Path,
    IReadOnlyDictionary<string, string> Headers,
    byte[] Bytes
)
{
    public string Body => Encoding.UTF8.GetString(Bytes);

    public string Token => Path[(Path.LastIndexOf('/') + 1)..];

    public string Bearer => Headers["authorization"].Split(' ')[1];
}

// A null status breaks the connection.
internal sealed record Answer(int? Status, string Body = "")
{
    public static readonly Answer Ok = new(200, "{}");

    public string? RetryAfter { get; init; }

    // The connection breaks after the headers and a part of the body.
    public bool BreaksBody { get; init; }

    public static Answer Apple(int status, string reason) =>
        new(status, $$"""{"reason":"{{reason}}"}""");

    public static Answer Access(string token, int seconds = 3600) =>
        new(
            200,
            $$"""{"access_token":"{{token}}","expires_in":{{seconds}},"token_type":"Bearer"}"""
        );

    public static Answer Google(int status, string code) =>
        new(
            status,
            $$$$$"""{"error":{"code":{{{{{status}}}}},"status":"{{{{{(status == 404 ? "NOT_FOUND" : code)}}}}}","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"{{{{{code}}}}}"}]}}"""
        );

    public static Answer WrongField(string field) =>
        new(
            400,
            $$$"""{"error":{"code":400,"status":"INVALID_ARGUMENT","details":[{"fieldViolations":[{"field":"{{{field}}}"}]}]}}"""
        );
}

// APNs and the two services of Google on the loopback, over TLS.
internal sealed class FakeProviders : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly X509Certificate2 _certificate;
    private readonly ConcurrentQueue<Received> _sends = new();
    private readonly ConcurrentQueue<Received> _exchanges = new();
    private readonly SemaphoreSlim _sent = new(0);
    private readonly SemaphoreSlim _exchanged = new(0);

    // The n-th push, from 1. It may move the clock or wait first.
    public Func<int, Received, Task<Answer>> OnSend { get; set; } =
        (_, _) => Task.FromResult(Answer.Ok);

    // The n-th request of an access token, from 1.
    public Func<int, Task<Answer>> OnExchange { get; set; } =
        number => Task.FromResult(Answer.Access($"access-{number}"));

    public IReadOnlyList<Received> Sends => [.. _sends];

    public IReadOnlyList<Received> Exchanges => [.. _exchanges];

    public Uri Address => new(_app.Urls.Single());

    private FakeProviders(WebApplication app, X509Certificate2 certificate)
    {
        _app = app;
        _certificate = certificate;
        app.Run(HandleAsync);
    }

    public static async Task<FakeProviders> StartAsync()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=127.0.0.1",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using X509Certificate2 created = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
            created.Export(X509ContentType.Pkcs12),
            null
        );
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(kestrel =>
            kestrel.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Protocols = HttpProtocols.Http1AndHttp2;
                listen.UseHttps(certificate);
            })
        );
        var providers = new FakeProviders(builder.Build(), certificate);
        await providers._app.StartAsync();
        return providers;
    }

    public void Trust(SocketsHttpHandler handler) =>
        handler.SslOptions.RemoteCertificateValidationCallback = (
            _,
            certificate,
            _,
            _
        ) =>
            certificate?.GetCertHashString()
            == _certificate.GetCertHashString();

    public Task NextSendAsync() => NextAsync(_sent);

    public Task NextExchangeAsync() => NextAsync(_exchanged);

    public async ValueTask DisposeAsync()
    {
        using var now = new CancellationTokenSource();
        await now.CancelAsync();
        // Requests that a test never answers are dropped.
        await _app.StopAsync(now.Token);
        await _app.DisposeAsync();
        _certificate.Dispose();
        _sent.Dispose();
        _exchanged.Dispose();
    }

    private static async Task NextAsync(SemaphoreSlim arrived) =>
        Assert.True(
            await arrived.WaitAsync(TimeSpan.FromSeconds(30)),
            "No request arrived."
        );

    private async Task HandleAsync(HttpContext context)
    {
        using var body = new MemoryStream();
        await context.Request.Body.CopyToAsync(body);
        var received = new Received(
            context.Request.Protocol,
            context.Request.Path.Value!,
            context.Request.Headers.ToDictionary(
                pair => pair.Key,
                pair => pair.Value.ToString(),
                StringComparer.OrdinalIgnoreCase
            ),
            body.ToArray()
        );
        bool exchange = received.Path == "/token";
        ConcurrentQueue<Received> queue = exchange ? _exchanges : _sends;
        int number;
        lock (queue)
        {
            queue.Enqueue(received);
            number = queue.Count;
        }
        (exchange ? _exchanged : _sent).Release();
        Answer answer = await (
            exchange ? OnExchange(number) : OnSend(number, received)
        );
        if (answer.Status is not { } status)
        {
            context.Abort();
            return;
        }
        context.Response.StatusCode = status;
        if (answer.RetryAfter is { } wait)
        {
            context.Response.Headers.RetryAfter = wait;
        }
        if (status is >= 300 and < 400)
        {
            context.Response.Headers.Location = "/elsewhere";
        }
        // A 204 takes no body, not even an empty one.
        if (answer.Body.Length > 0)
        {
            await context.Response.WriteAsync(answer.Body);
        }
        if (answer.BreaksBody)
        {
            await context.Response.Body.FlushAsync();
            context.Abort();
        }
    }
}
