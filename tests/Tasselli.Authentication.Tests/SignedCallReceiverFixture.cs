using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The context of the calls in the tests, as the guide shows it.
public sealed record CallContext
{
    public required string Channel { get; init; }
    public string? Locale { get; init; }
}

[JsonSourceGenerationOptions(
    JsonSerializerDefaults.Strict,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip
)]
[JsonSerializable(typeof(CallContext))]
internal sealed partial class CallJson : JsonSerializerContext;

// A receiver on real Kestrel, with TLS and with a plain port, and callers with
// a key of their own. Requests go out as text where HttpClient would change
// them.
internal sealed class SignedCallReceiverFixture : IAsyncDisposable
{
    public const string Name = "orders-eu";
    public const string Account = "acct-1042";
    public const string Web = """{"channel":"web"}""";

    public static readonly Guid User = new(
        "2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25"
    );

    private readonly string _folder = Directory
        .CreateTempSubdirectory("tasselli-receiver-")
        .FullName;

    private readonly Dictionary<string, SignedCallSigningKey> _keys = [];
    private readonly HttpClient _client = new(
        new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            SslOptions = { RemoteCertificateValidationCallback = IsOurs },
        }
    );

    private WebApplication? _app;

    // The names are new for each test, because the metrics are of the process.
    public string Edge { get; } = "edge-" + Guid.NewGuid().ToString("N")[..8];
    public string Other { get; } = "other-" + Guid.NewGuid().ToString("N")[..8];
    public ManualClock Now { get; } = new();
    public TimeProvider? Clock { get; set; }
    public string Environment { get; set; } = "Production";
    public X509Certificate2 Certificate { get; set; } =
        OidcTestCertificate.Shared;
    public SignedCallLogs Logs { get; } = new();
    public SignedCallSignals Signals { get; } = new();
    public Action<SignedCallReceiverOptions> Options { get; set; } = _ => { };

    // Registered before the receiver and after it.
    public Action<IServiceCollection> Before { get; set; } = _ => { };
    public Action<IServiceCollection> After { get; set; } = _ => { };
    public Dictionary<string, string?> Settings { get; } = [];
    public bool WithContext { get; set; } = true;
    public Action<WebApplication>? Map { get; set; }
    public ConcurrentQueue<string> Reached { get; } = new();

    public IServiceProvider Services => _app!.Services;

    public SignedCallReceiverFixture()
    {
        AddKey(Edge);
        AddKey(Other);
    }

    public string PathOf(string caller) => Path.Combine(_folder, caller);

    // A new key pair, whose public half replaces the file of the caller.
    public SignedCallSigningKey AddKey(string caller)
    {
        SignedCallSigningKey key = NewKey(caller);
        _keys[caller] = key;
        Write(caller, key.PublicKeyPem());
        return key;
    }

    public SignedCallSigningKey KeyOf(string caller) => _keys[caller];

    public static SignedCallSigningKey NewKey(string caller)
    {
        Assert.Null(
            SignedCallPem.ReadPrivateKey(
                Encoding.ASCII.GetBytes(SignedCallTestKeys.New().Private),
                caller,
                out SignedCallSigningKey? key
            )
        );
        return key!;
    }

    public void Write(string caller, string text)
    {
        File.WriteAllText(PathOf(caller), text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                PathOf(caller),
                UnixFileMode.UserRead | UnixFileMode.UserWrite
            );
        }
    }

    public async Task<SignedCallReceiverFixture> StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = Environment }
        );
        builder.Configuration.AddInMemoryCollection(Settings);
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(Logs);
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(IPAddress.Loopback, 0, listen =>
                listen.UseHttps(Certificate)
            );
            kestrel.Listen(IPAddress.Loopback, 0, listen =>
                listen.Protocols = HttpProtocols.Http1
            );
        });
        builder.Services.AddSingleton(Clock ?? Now);
        builder.Services.AddSingleton<ISecuritySignalWriter>(Signals);
        Before(builder.Services);
        if (WithContext)
        {
            builder.Services.AddTasselliSignedCallReceiver(
                Configure,
                CallJson.Default.CallContext
            );
        }
        else
        {
            builder.Services.AddTasselliSignedCallReceiver(Configure);
        }
        After(builder.Services);
        _app = builder.Build();
        _app.Use(
            (context, next) =>
            {
                Reached.Enqueue(context.Request.Path.Value ?? "");
                return next(context);
            }
        );
        (Map ?? MapDefault)(_app);
        await _app.StartAsync();
        return this;
    }

    // The message of a start that has to stop.
    public async Task<string> RefusedStartAsync()
    {
        Exception error = await Assert.ThrowsAnyAsync<Exception>(StartAsync);
        return error.Message;
    }

    public void MapDefault(WebApplication app)
    {
        app.MapMethods(
                "/orders/{**rest}",
                ["GET", "HEAD", "DELETE"],
                (HttpContext http, string? rest) => Echo(http)
            )
            .RequireSignedCall(Edge);
        app.MapGet("/health/live", (HttpContext http) =>
            Results.Text(
                "live "
                    + SignedCallFormat.Headers.Count(
                        http.Request.Headers.ContainsKey
                    )
            )
        );
    }

    public Uri Address(bool plain) =>
        new(
            _app!
                .Services.GetRequiredService<IServer>()
                .Features.Get<IServerAddressesFeature>()!
                .Addresses.Single(address =>
                    address.StartsWith("http://", StringComparison.Ordinal)
                    == plain
                )
        );

    // What an endpoint sees of the call.
    public static IResult Echo(HttpContext http) => Results.Text(Text(http));

    public static string Text(HttpContext http)
    {
        SignedCall call = http.GetSignedCall();
        return string.Join(
            '|',
            [
                call.Caller,
                call.RequestId,
                call.Subject.Authority,
                call.Subject.UserId.ToString("D"),
                call.AccountId,
                http.Request.Path.Value,
                http.Request.QueryString.Value,
                "headers "
                    + SignedCallFormat.Headers.Count(
                        http.Request.Headers.ContainsKey
                    ),
                string.Join(',', http.User.Claims.Select(claim => claim.Type)),
            ]
        );
    }

    // The seven headers of a good call; each argument makes another one.
    public Dictionary<string, string> Sign(
        string target,
        string method = "GET",
        string? caller = null,
        string receiver = Name,
        string context = Web,
        TimeSpan age = default,
        SignedCallSigningKey? key = null,
        string? requestId = null,
        string body = ""
    )
    {
        SignedCallHeaders headers = SignedCallFormat.Sign(
            key ?? _keys[caller ?? Edge],
            method,
            target,
            receiver,
            User,
            Account,
            Encoding.UTF8.GetBytes(context),
            Encoding.UTF8.GetBytes(body),
            (Clock ?? Now).GetUtcNow() - age,
            requestId ?? SignedCallFormat.NewRequestId()
        );
        return new()
        {
            [SignedCallFormat.DigestHeader] = headers.ContentDigest,
            [SignedCallFormat.ReceiverHeader] = headers.Receiver,
            [SignedCallFormat.UserHeader] = headers.User,
            [SignedCallFormat.AccountHeader] = headers.Account,
            [SignedCallFormat.ContextHeader] = headers.Context,
            [SignedCallFormat.InputHeader] = headers.SignatureInput,
            [SignedCallFormat.SignatureHeader] = headers.Signature,
        };
    }

    // Exactly this target and these header lines over HTTP/1.1.
    public async Task<SignedCallResponse> SendAsync(
        string target,
        IEnumerable<KeyValuePair<string, string>>? headers = null,
        string method = "GET",
        string body = "",
        bool plain = false,
        Action? beforeBody = null
    )
    {
        using var guard = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        using var socket = new TcpClient();
        await socket.ConnectAsync(
            IPAddress.Loopback,
            Address(plain).Port,
            guard.Token
        );
        Stream stream = socket.GetStream();
        if (!plain)
        {
            var tls = new SslStream(stream, false, IsOurs);
            await tls.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    ApplicationProtocols = [SslApplicationProtocol.Http11],
                },
                guard.Token
            );
            stream = tls;
        }
        await using Stream connection = stream;
        StringBuilder text = new StringBuilder()
            .Append(method)
            .Append(' ')
            .Append(target)
            .Append(" HTTP/1.1\r\nHost: localhost\r\n");
        foreach ((string name, string value) in headers ?? [])
        {
            text.Append(name).Append(": ").Append(value).Append("\r\n");
        }
        if (beforeBody is not null)
        {
            // The server answers 100 when somebody starts to read the body.
            text.Append("Expect: 100-continue\r\n\r\n");
            await connection.WriteAsync(
                Encoding.Latin1.GetBytes(text.ToString()),
                guard.Token
            );
            Assert.Equal(
                100,
                (await ReadAsync(connection, true, guard.Token)).Status
            );
            beforeBody();
            text.Clear();
        }
        else
        {
            text.Append("\r\n");
        }
        text.Append(body);
        await connection.WriteAsync(
            Encoding.Latin1.GetBytes(text.ToString()),
            guard.Token
        );
        return await ReadAsync(connection, method == "HEAD", guard.Token);
    }

    // The same over HTTP/2.
    public async Task<SignedCallResponse> SendHttp2Async(
        string target,
        Dictionary<string, string>? headers = null,
        string method = "GET",
        HttpContent? content = null,
        string? protocol = null
    )
    {
        using var request = new HttpRequestMessage(
            new HttpMethod(method),
            new Uri(
                Address(plain: false).ToString().TrimEnd('/') + target,
                new UriCreationOptions
                {
                    DangerousDisablePathAndQueryCanonicalization = true,
                }
            )
        )
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = content,
        };
        request.Headers.Protocol = protocol;
        foreach ((string name, string value) in headers ?? [])
        {
            Assert.True(request.Headers.TryAddWithoutValidation(name, value));
        }
        using HttpResponseMessage response = await _client.SendAsync(request);
        return new(
            (int)response.StatusCode,
            response
                .Headers.Concat(response.Content.Headers)
                .ToDictionary(
                    header => header.Key,
                    header => string.Join(", ", header.Value),
                    StringComparer.OrdinalIgnoreCase
                ),
            await response.Content.ReadAsStringAsync()
        );
    }

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }
        Logs.Dispose();
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    private static bool IsOurs(
        object sender,
        System.Security.Cryptography.X509Certificates.X509Certificate? certificate,
        System.Security.Cryptography.X509Certificates.X509Chain? chain,
        SslPolicyErrors errors
    ) =>
        certificate?.GetCertHashString(HashAlgorithmName.SHA256)
        == OidcTestCertificate.Shared.GetCertHashString(
            HashAlgorithmName.SHA256
        );

    private static async Task<SignedCallResponse> ReadAsync(
        Stream stream,
        bool headersOnly,
        CancellationToken cancellationToken
    )
    {
        var text = new StringBuilder();
        byte[] buffer = new byte[4096];
        int end;
        while (
            (
                end = text.ToString()
                    .IndexOf("\r\n\r\n", StringComparison.Ordinal)
            ) < 0
        )
        {
            await MoreAsync();
        }
        string[] lines = text.ToString()[..end].Split("\r\n");
        var headers = lines[1..]
            .Select(line => line.Split(": ", 2))
            .ToDictionary(
                pair => pair[0],
                pair => pair[1],
                StringComparer.OrdinalIgnoreCase
            );
        int start = end + 4;
        if (
            !headersOnly
            && headers.TryGetValue("Content-Length", out string? length)
        )
        {
            while (
                text.Length - start
                < int.Parse(
                    length,
                    System.Globalization.CultureInfo.InvariantCulture
                )
            )
            {
                await MoreAsync();
            }
        }
        return new(
            int.Parse(
                lines[0].Split(' ')[1],
                System.Globalization.CultureInfo.InvariantCulture
            ),
            headers,
            text.ToString()[start..]
        );

        async Task MoreAsync()
        {
            int read = await stream.ReadAsync(buffer, cancellationToken);
            Assert.True(read > 0, "The server closed the connection.");
            text.Append(Encoding.Latin1.GetString(buffer, 0, read));
        }
    }

    private void Configure(SignedCallReceiverOptions options)
    {
        options.Name = Name;
        foreach (string caller in (string[])[Edge, Other])
        {
            options.Callers[caller] = new()
            {
                PublicKeysFile = PathOf(caller),
                Authority = "example",
            };
        }
        options.OpenPaths.Add("/health/live");
        Options(options);
    }
}

internal sealed record SignedCallResponse(
    int Status,
    IReadOnlyDictionary<string, string> Headers,
    string Body
);

internal sealed class SignedCallSignals : ISecuritySignalWriter
{
    private readonly ConcurrentQueue<SecuritySignal> _all = new();

    public SecuritySignal[] All => [.. _all];

    public bool TryWrite(SecuritySignal signal)
    {
        _all.Enqueue(signal);
        return true;
    }
}

internal sealed class SignedCallLogs : ILoggerProvider
{
    private readonly ConcurrentQueue<(
        string Category,
        LogLevel Level,
        string Text
    )> _all = new();

    public string[] Everything => [.. _all.Select(entry => entry.Text)];

    // Of the calls and their files.
    public string[] Of(LogLevel level) =>
        [
            .. _all.Where(entry =>
                    entry.Level == level
                    && entry.Category.Contains(
                        "SignedCall",
                        StringComparison.Ordinal
                    )
                )
                .Select(entry => entry.Text),
        ];

    public ILogger CreateLogger(string categoryName) =>
        new Logger(this, categoryName);

    public void Dispose() => _all.Clear();

    private sealed class Logger(SignedCallLogs logs, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) =>
            logs._all.Enqueue(
                (category, logLevel, formatter(state, exception) + exception)
            );
    }
}
