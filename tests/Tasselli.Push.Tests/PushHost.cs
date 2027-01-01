using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Tasselli.Push.Tests;

// Every log from Trace up, with exceptions in full.
internal sealed class LogSink : ILoggerProvider, ILogger
{
    private readonly ConcurrentQueue<(LogLevel Level, string Text)> _entries =
        new();

    public IReadOnlyList<(LogLevel Level, string Text)> Entries =>
        [.. _entries];

    public string Text => string.Join('\n', _entries.Select(x => x.Text));

    public ILogger CreateLogger(string categoryName) => this;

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
        _entries.Enqueue(
            (logLevel, $"{formatter(state, exception)} {exception}")
        );

    public void Dispose() { }
}

// A host with one app named "main" that reaches the fake providers.
internal sealed class PushHost : IAsyncDisposable
{
    public const string TeamId = "TEAM123456";
    public const string KeyId = "KEY1234567";
    public const string BundleId = "com.example.app";
    public const string Email =
        "sender@example-project.iam.gserviceaccount.com";

    private ServiceProvider _services = null!;

    public PushClock Clock { get; } = new();

    public LogSink Logs { get; } = new();

    public FakeProviders Providers { get; private set; } = null!;

    public ECDsa AppleKey { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public RSA GoogleKey { get; } = RSA.Create(2048);

    public IPushSender Sender => _services.GetRequiredService<IPushSender>();

    // The targets of the next pushes are unique, so a leak can be searched for.
    public string AppleToken { get; } =
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    public string GoogleToken { get; } =
        "google-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    public static async Task<PushHost> StartAsync(
        Action<PushHost, PushOptions>? change = null
    )
    {
        var host = new PushHost
        {
            Providers = await FakeProviders.StartAsync(),
        };
        host._services = host.Build(change);
        return host;
    }

    public ServiceProvider Build(Action<PushHost, PushOptions>? change = null)
    {
        var services = new ServiceCollection();
        services.AddLogging(logging =>
            logging.SetMinimumLevel(LogLevel.Trace).AddProvider(Logs)
        );
        services.AddSingleton<TimeProvider>(Clock);
        services.AddTasselliPush(options =>
        {
            options.Apps["main"] = App();
            options.ConfigureHandler = Providers.Trust;
            change?.Invoke(this, options);
        });
        return services.BuildServiceProvider();
    }

    public PushAppOptions App(bool allowCallPush = false) =>
        new()
        {
            Apple = new()
            {
                TeamId = TeamId,
                BundleId = BundleId,
                AllowCallPush = allowCallPush,
                Production = Key(),
                Development = Key(),
            },
            Google = new()
            {
                ServiceAccountJson = ServiceAccount(),
                Address = Providers.Address,
            },
        };

    public ApplePushKey Key() =>
        new()
        {
            KeyId = KeyId,
            PrivateKeyPem = AppleKey.ExportPkcs8PrivateKeyPem(),
            Address = Providers.Address,
        };

    public string ServiceAccount() =>
        new JsonObject
        {
            ["type"] = "service_account",
            ["project_id"] = "example-project",
            ["private_key_id"] = "key-1",
            ["private_key"] = GoogleKey.ExportPkcs8PrivateKeyPem(),
            ["client_email"] = Email,
            // Never read.
            ["token_uri"] = "https://elsewhere.invalid/token",
        }.ToJsonString();

    public PushRequest Apple(Func<PushTarget?>? target = null) =>
        new()
        {
            App = "main",
            Platform = PushPlatform.Apple,
            Payload = """{"aps":{"alert":"hello"},"n":1}""",
            ExpiresAt = Clock.Now.AddSeconds(60),
            Target = _ =>
                ValueTask.FromResult(
                    target is null
                        ? PushTarget.ForApple(
                            AppleToken,
                            ApplePushEnvironment.Production
                        )
                        : target()
                ),
        };

    public PushRequest Google(Func<PushTarget?>? target = null) =>
        new()
        {
            App = "main",
            Platform = PushPlatform.Google,
            Payload = """{"n":"1"}""",
            ExpiresAt = Clock.Now.AddSeconds(60),
            Target = _ =>
                ValueTask.FromResult(
                    target is null
                        ? PushTarget.ForFirebaseToken(GoogleToken)
                        : target()
                ),
        };

    public Task<PushResult> SendAsync(PushRequest request) =>
        Sender.SendAsync(request, CancellationToken.None);

    public async ValueTask DisposeAsync()
    {
        await _services.DisposeAsync();
        await Providers.DisposeAsync();
        AppleKey.Dispose();
        GoogleKey.Dispose();
    }
}
