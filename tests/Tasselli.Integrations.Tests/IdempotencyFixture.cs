using System.Collections.Concurrent;
using System.Data.Common;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Idempotency;
using Tasselli.Application.Security.Secrets;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Idempotency;
using Tasselli.Kernel.Security;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

internal sealed class IdempotencyContext(
    DbContextOptions<IdempotencyContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyTasselliIdempotency();
}

// The databases of a host that records keyed requests, the first the account
// database and one for each tenant after it: SQLite files, or databases of the
// PostgreSQL or SQL Server test server. The tenant "t1" is database 1.
internal sealed class IdempotencyFixture : IAsyncDisposable
{
    private readonly List<string> _paths = [];
    private readonly bool _server;
    private readonly DbContextOptions<IdempotencyContext>[] _options;

    public TestClock Clock { get; } =
        new(new(2026, 12, 27, 9, 0, 0, TimeSpan.Zero));

    public SwitchProtector Protector { get; } = new();

    public StoreLog Log { get; } = new();

    // Between the store and the database, when a test sets it.
    public IInterceptor? Interceptor { get; set; }

    public FakeTenantRouter Router { get; }

    public EfIdempotencyStore Store { get; }

    private IdempotencyFixture(bool server, int databases)
    {
        _server = server;
        _options =
        [
            .. Enumerable.Range(0, databases).Select(_ => Options(server)),
        ];
        Router = new FakeTenantRouter([
            .. Enumerable.Range(0, databases).Select(index => (short)index),
        ])
        {
            Scope = tenant =>
                databases == 1 ? (short)0
                : tenant is ['t', var digit] && digit - '0' < databases
                    ? (short)(digit - '0')
                : null,
            Open = (database, _, _) =>
                new(
                    Interceptor is { } interceptor
                        ? new IdempotencyContext(
                            new DbContextOptionsBuilder<IdempotencyContext>(
                                _options[database.Index]
                            )
                                .AddInterceptors(interceptor)
                                .Options
                        )
                        : Context(database.Index)
                ),
        };
        Store = NewStore();
    }

    public static async Task<IdempotencyFixture> CreateAsync(
        bool server = false,
        int databases = 1
    )
    {
        var fixture = new IdempotencyFixture(server, databases);
        for (short index = 0; index < databases; index++)
        {
            await using IdempotencyContext context = fixture.Context(index);
            await context.Database.EnsureCreatedAsync();
        }
        return fixture;
    }

    // Another node of the host.
    public EfIdempotencyStore NewStore() => new(Router, Protector, Clock, Log);

    public IdempotencyContext Context(short index = 0) => new(_options[index]);

    public async Task<IdempotencyRecord[]> RowsAsync(short index = 0)
    {
        await using IdempotencyContext context = Context(index);
        return await context
            .Set<IdempotencyRecord>()
            .AsNoTracking()
            .ToArrayAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_server)
        {
            for (short index = 0; index < _options.Length; index++)
            {
                await using IdempotencyContext context = Context(index);
                await context.Database.EnsureDeletedAsync();
            }
        }
        foreach (string path in _paths)
        {
            foreach (string end in new[] { "", "-wal", "-shm" })
            {
                File.Delete(path + end);
            }
        }
    }

    private DbContextOptions<IdempotencyContext> Options(bool server)
    {
        var builder = new DbContextOptionsBuilder<IdempotencyContext>();
        if (server)
        {
            TestServer.Use(builder, "idem");
            return builder.Options;
        }
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-idempotency-" + Guid.NewGuid().ToString("N") + ".db"
        );
        _paths.Add(path);
        return builder
            .UseSqlite(
                "Data Source=" + path + ";Pooling=False;Default Timeout=30"
            )
            .Options;
    }
}

internal sealed class StoreLog : ILogger<EfIdempotencyStore>
{
    public ConcurrentQueue<string> Lines { get; } = [];

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter
    ) => Lines.Enqueue(logLevel + " " + formatter(state, exception));
}

// The database did it, and the answer was lost.
internal sealed class LostAnswers
    : ISaveChangesInterceptor,
        IDbCommandInterceptor
{
    public int Left { get; set; } = 1;

    public ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    ) =>
        Lost()
            ? throw new DbUpdateException("The connection was lost.")
            : ValueTask.FromResult(result);

    // What the second try of a retrying strategy counts.
    public ValueTask<int> NonQueryExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    ) =>
        ValueTask.FromResult(
            eventData.CommandSource == CommandSource.ExecuteUpdate && Lost()
                ? 0
                : result
        );

    private bool Lost() => Left-- > 0;
}

// Data Protection with a key ring that can be lost or not answer.
internal sealed class SwitchProtector : IBinarySecretProtector
{
    private readonly DataProtectionSecretProtector _inner = new(
        new EphemeralDataProtectionProvider()
    );

    public Exception? Failure { get; set; }

    public byte[] Protect(
        SecretProtectionScope scope,
        ReadOnlySpan<byte> plaintext,
        int maximumPlaintextBytes
    ) =>
        Failure is { } error
            ? throw error
            : _inner.Protect(scope, plaintext, maximumPlaintextBytes);

    public byte[] Unprotect(
        SecretProtectionScope scope,
        byte[] ciphertext,
        int maximumPlaintextBytes
    ) =>
        Failure is { } error
            ? throw error
            : _inner.Unprotect(scope, ciphertext, maximumPlaintextBytes);
}

// The time of the test, and timers that end only when a test moves them.
internal sealed class SplitClock(TimeProvider now, StepClock timers)
    : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now.GetUtcNow();

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period
    ) => timers.CreateTimer(callback, state, dueTime, period);
}

// A store that fails when the test says so.
internal sealed class SwitchStore(IIdempotencyStore inner) : IIdempotencyStore
{
    public bool ClaimFails { get; set; }
    public bool CompleteFails { get; set; }

    public Task<IdempotencyClaim> ClaimAsync(
        IdempotencyRequest request,
        TimeSpan lease,
        CancellationToken cancellationToken
    ) =>
        ClaimFails
            ? throw new IOException("down")
            : inner.ClaimAsync(request, lease, cancellationToken);

    public Task CompleteAsync(
        IdempotencyRequest request,
        Guid leaseToken,
        byte[]? response,
        DateTimeOffset expires,
        CancellationToken cancellationToken
    ) =>
        CompleteFails
            ? throw new IOException("down")
            : inner.CompleteAsync(
                request,
                leaseToken,
                response,
                expires,
                cancellationToken
            );

    public Task ReleaseAsync(
        IdempotencyRequest request,
        Guid leaseToken,
        CancellationToken cancellationToken
    ) => inner.ReleaseAsync(request, leaseToken, cancellationToken);
}

// A product behind an API key: X-Caller names the consumer, and
// X-Other-Caller an identity Tasselli does not know.
internal sealed class IdempotencyHost : IAsyncDisposable
{
    public const string Key = "0123456789abcdef-A_1";

    private WebApplication _app = null!;

    public required IdempotencyFixture Fixture { get; init; }
    public StepClock Timers { get; } = new();
    public required SwitchStore Store { get; init; }
    public HttpClient Client { get; private set; } = null!;

    // Around the endpoint, with the RequestAborted of the server.
    public Func<HttpContext, RequestDelegate, Task>? Around { get; set; }

    public static async Task<IdempotencyHost> StartAsync(
        IdempotencyFixture fixture,
        Action<WebApplication> map,
        Action<TasselliIdempotencyOptions>? configure = null,
        Action<IServiceCollection>? more = null
    )
    {
        var host = new IdempotencyHost
        {
            Fixture = fixture,
            Store = new SwitchStore(fixture.Store),
        };
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(
            new SplitClock(fixture.Clock, host.Timers)
        );
        builder.Services.AddSingleton<IIdempotencyStore>(host.Store);
        builder.Services.AddTasselliIdempotency(configure);
        builder.Services.AddTasselliTenantScope();
        builder
            .Services.AddAuthentication("caller")
            .AddScheme<AuthenticationSchemeOptions, CallerHandler>(
                "caller",
                _ => { }
            );
        builder.Services.AddAuthorization();
        more?.Invoke(builder.Services);
        host._app = builder.Build();
        host._app.Use(next =>
            http => host.Around is { } around ? around(http, next) : next(http)
        );
        host._app.UseRouting();
        host._app.UseAuthentication();
        host._app.UseAuthorization();
        map(host._app);
        await host._app.StartAsync();
        host.Client = host._app.GetTestClient();
        return host;
    }

    public async Task<Answer> SendAsync(
        string path,
        string? key = Key,
        string body = "{\"amount\":1}",
        string? caller = "acme",
        string contentType = "application/json",
        HttpMethod? method = null,
        bool chunked = false,
        CancellationToken cancellationToken = default,
        params (string Name, string Value)[] headers
    )
    {
        using var request = new HttpRequestMessage(
            method ?? HttpMethod.Post,
            path
        )
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body)),
        };
        if (chunked)
        {
            request.Headers.TransferEncodingChunked = true;
            request.Content = new StreamContent(new Unsized(body));
        }
        request.Content.Headers.TryAddWithoutValidation(
            "Content-Type",
            contentType
        );
        if (key is not null)
        {
            request.Headers.Add("Idempotency-Key", key);
        }
        if (caller is not null)
        {
            request.Headers.Add("X-Caller", caller);
        }
        foreach ((string name, string value) in headers)
        {
            request.Headers.TryAddWithoutValidation(name, value);
        }
        using HttpResponseMessage response = await Client.SendAsync(
            request,
            cancellationToken
        );
        return new(
            response.StatusCode,
            await response.Content.ReadAsStringAsync(cancellationToken),
            response
                .Headers.Concat(response.Content.Headers)
                .ToDictionary(
                    header => header.Key,
                    header => string.Join(", ", header.Value),
                    StringComparer.OrdinalIgnoreCase
                )
        );
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _app.DisposeAsync();
    }

    // A body whose length nobody declares.
    private sealed class Unsized(string text)
        : MemoryStream(Encoding.UTF8.GetBytes(text))
    {
        public override bool CanSeek => false;
    }

    internal sealed record Answer(
        HttpStatusCode Status,
        string Body,
        Dictionary<string, string> Headers
    )
    {
        public bool Replayed =>
            Headers.GetValueOrDefault("Idempotency-Replayed") == "true";

        public string? Code
        {
            get
            {
                using var json = JsonDocument.Parse(Body);
                return json
                    .RootElement.GetProperty("error")
                    .GetProperty("code")
                    .GetString();
            }
        }
    }

    private sealed class CallerHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder
    )
        : AuthenticationHandler<AuthenticationSchemeOptions>(
            options,
            logger,
            encoder
        )
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            Claim? claim =
                Request.Headers.TryGetValue(
                    "X-Caller",
                    out StringValues consumer
                )
                    ? new Claim(TasselliClaimTypes.ConsumerId, consumer!)
                : Request.Headers.TryGetValue(
                    "X-Other-Caller",
                    out StringValues other
                )
                    ? new Claim("sub", other!)
                : null;
            return Task.FromResult(
                claim is null
                    ? AuthenticateResult.NoResult()
                    : AuthenticateResult.Success(
                        new AuthenticationTicket(
                            new ClaimsPrincipal(
                                new ClaimsIdentity([claim], Scheme.Name)
                            ),
                            Scheme.Name
                        )
                    )
            );
        }
    }
}
