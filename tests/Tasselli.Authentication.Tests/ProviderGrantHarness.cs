using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The identity tables the grant store writes audit rows to, the access chain
// and provider_grants.
internal sealed class GrantContext(DbContextOptions<GrantContext> options)
    : AccessChainContextBase(options, false)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfiguration(new ProviderGrantConfiguration());
    }
}

// A reversible protector that checks the scope on the way back, records
// every scope it protected under and loses its keys on demand.
internal sealed class GrantProtector : ISecretProtector
{
    private readonly ConcurrentQueue<SecretProtectionScope> _scopes = new();

    public IReadOnlyCollection<SecretProtectionScope> Scopes => [.. _scopes];

    public bool Broken { get; set; }

    // What the key store fails with: a lost key unless the test says more.
    public Exception? Cause { get; set; }

    // Fails only the scopes that carry this purpose.
    public string? BrokenPurpose { get; set; }

    // The key ring's current key: a new generation wraps differently and
    // still reads what the older ones wrapped.
    public int Generation { get; set; }

    public string Protect(SecretProtectionScope scope, string plaintext)
    {
        _scopes.Enqueue(scope);
        return (Generation == 0 ? "p:" : "p" + Generation + ":")
            + Convert.ToHexString(
                Encoding.UTF8.GetBytes(Key(scope) + "|" + plaintext)
            );
    }

    public string Unprotect(SecretProtectionScope scope, string ciphertext)
    {
        if (
            Broken
            || BrokenPurpose is { } purpose && scope.Purposes.Contains(purpose)
        )
        {
            throw new CryptographicException(
                "The key ring has no such key.",
                Cause
            );
        }
        string text = Encoding.UTF8.GetString(
            Convert.FromHexString(ciphertext[(ciphertext.IndexOf(':') + 1)..])
        );
        string prefix = Key(scope) + "|";
        return text.StartsWith(prefix, StringComparison.Ordinal)
            ? text[prefix.Length..]
            : throw new CryptographicException("Wrong scope.");
    }

    private static string Key(SecretProtectionScope scope) =>
        scope.Authority + "/" + string.Join('/', scope.Purposes);
}

// The revocation service of a test: records every request and answers by a
// function, optionally after a gate.
internal sealed class GrantRevocation : IProviderTokenRevocation
{
    private readonly ConcurrentQueue<ProviderTokenRevocationRequest> _requests =
        new();

    public IReadOnlyList<ProviderTokenRevocationRequest> Requests =>
        [.. _requests];

    public Func<
        ProviderTokenRevocationRequest,
        ProviderTokenRevocationResult
    > Answer { get; set; } = _ => new(ProviderTokenRevocationOutcome.Revoked);

    public Func<ProviderTokenRevocationRequest, Task>? Gate { get; set; }

    public async Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationRequest request,
        CancellationToken cancellationToken
    )
    {
        _requests.Enqueue(request);
        if (Gate is { } gate)
        {
            await gate(request).WaitAsync(cancellationToken);
        }
        return Answer(request);
    }
}

// Every message and exception the store logs, formatted.
internal sealed class GrantLog : Microsoft.Extensions.Logging.ILogger
{
    private readonly ConcurrentQueue<string> _lines = new();

    public IReadOnlyList<string> Lines => [.. _lines];

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) =>
        true;

    public void Log<TState>(
        Microsoft.Extensions.Logging.LogLevel logLevel,
        Microsoft.Extensions.Logging.EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter
    ) =>
        _lines.Enqueue(
            logLevel + " " + formatter(state, exception) + " " + exception
        );
}

internal sealed class GrantSignals : ISecuritySignalWriter
{
    private readonly ConcurrentQueue<SecuritySignal> _written = new();

    public IReadOnlyList<SecuritySignal> Written => [.. _written];

    public bool TryWrite(SecuritySignal signal)
    {
        _written.Enqueue(signal);
        return true;
    }
}

// The grant store counters of a test; the counters are process-wide, so the
// tests that read them are one class.
internal sealed class GrantMetrics : IDisposable
{
    private readonly MeterListener _listener = new();
    private long _pending;
    private long _unboundLink;

    public long Pending => Interlocked.Read(ref _pending);

    public long UnboundLink => Interlocked.Read(ref _unboundLink);

    public GrantMetrics()
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Authentication"
                && instrument.Name.StartsWith(
                    "tasselli.provider_grants.",
                    StringComparison.Ordinal
                )
            )
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) =>
            {
                Assert.True(tags.IsEmpty, "The counters carry no tags.");
                if (instrument.Name == "tasselli.provider_grants.pending")
                {
                    Interlocked.Add(ref _pending, value);
                }
                else if (
                    instrument.Name == "tasselli.provider_grants.unbound_link"
                )
                {
                    Interlocked.Add(ref _unboundLink, value);
                }
            }
        );
        _listener.Start();
    }

    public void Dispose() => _listener.Dispose();
}

// The provider grant store over a fixture database: SQLite by default,
// PostgreSQL (or SQL Server through the same suite) when the test server is
// configured.
internal sealed class GrantHarness : IAsyncDisposable
{
    public const string Issuer = "https://appleid.apple.com";
    public const string Web = "com.example.web";
    public const string App = "com.example.app";
    public const int KeyRow = 2;

    public AccessChainFixture<GrantContext> F { get; }

    public GrantProtector Protector { get; } = new();

    public GrantRevocation Revocation { get; } = new();

    public GrantSignals Signals { get; } = new();

    public GrantLog Log { get; } = new();

    public ProviderGrantWake Wake { get; } = new();

    public ProviderGrantStoreOptions Options { get; }

    public EfProviderGrantStore<GrantContext> Store { get; }

    public AuthenticationSubject Subject => F.Subject;

    public string SubjectKey => AuthenticationRules.SubjectKey(Subject);

    public AuthenticationSubject Other { get; } =
        new("cloud", TestUserIds.Of("user-2"));

    public DateTimeOffset Now => F.Clock.GetUtcNow();

    private GrantHarness(bool postgres, ProviderGrantStoreOptions options)
    {
        F = new AccessChainFixture<GrantContext>(
            context => new(context),
            postgres,
            false,
            null,
            null
        );
        Options = options;
        Store = Node();
    }

    public static async Task<GrantHarness> CreateAsync(
        bool postgres,
        Action<ProviderGrantStoreOptions>? configure = null
    )
    {
        var options = new ProviderGrantStoreOptions();
        configure?.Invoke(options);
        var harness = new GrantHarness(postgres, options);
        await harness.F.InitializeAsync();
        return harness;
    }

    // Another node over the same database, clock and options.
    public EfProviderGrantStore<GrantContext> Node() =>
        new(
            F,
            Protector,
            F.Store,
            "cloud",
            Microsoft.Extensions.Options.Options.Create(Options),
            F.Clock,
            Wake,
            () => Signals,
            Log
        );

    public EfProviderGrantErasure<GrantContext> Participant() =>
        new(Store, Revocation);

    public ProviderTokens Tokens(
        string provider = "apple",
        string issuer = Issuer,
        string subject = "apple-subject-1",
        string client = Web,
        OidcLoginPurpose purpose = OidcLoginPurpose.Login,
        AuthenticationSubject? bound = null,
        string? refresh = "refresh-token-canary-1",
        string? access = null,
        DateTimeOffset? expires = null,
        ExternalAccountNamespace? space = null
    ) =>
        new(
            new ProviderAccountKey(provider, issuer, subject)
            {
                ExternalAccount = space,
            },
            client,
            purpose,
            "context-1",
            ProviderTokenOrigin.Redirect,
            Now,
            bound,
            refresh,
            access,
            expires,
            []
        );

    public ProviderAccountKey Account(
        string provider = "apple",
        string subject = "apple-subject-1"
    ) => new(provider, Issuer, subject);

    // The grant rows, without the account hash key row.
    public async Task<List<ProviderGrantRecord>> RowsAsync()
    {
        await using GrantContext context = F.CreateDbContext();
        return await context
            .Set<ProviderGrantRecord>()
            .AsNoTracking()
            .Where(row => row.State != KeyRow)
            .OrderBy(row => row.OAuthClientId)
            .ThenBy(row => row.ProviderId)
            .ToListAsync();
    }

    public async Task<int> KeyRowsAsync()
    {
        await using GrantContext context = F.CreateDbContext();
        return await context
            .Set<ProviderGrantRecord>()
            .CountAsync(row => row.State == KeyRow);
    }

    public async Task<string> KeyPayloadAsync()
    {
        await using GrantContext context = F.CreateDbContext();
        return await context
            .Set<ProviderGrantRecord>()
            .Where(row => row.State == KeyRow)
            .Select(row => row.ProtectedPayload)
            .SingleAsync();
    }

    // The account hash key the store made, unwrapped as the store does.
    public async Task<byte[]> HashKeyAsync()
    {
        await using GrantContext context = F.CreateDbContext();
        string wrapped = await context
            .Set<ProviderGrantRecord>()
            .Where(row => row.State == KeyRow)
            .Select(row => row.ProtectedPayload)
            .SingleAsync();
        return Convert.FromBase64String(
            Protector.Unprotect(
                new SecretProtectionScope(
                    "cloud",
                    ["tasselli", "provider-grant-key"]
                ),
                wrapped
            )
        );
    }

    public static string AccountHash(
        byte[] key,
        string provider,
        string subject
    ) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                key,
                Encoding.UTF8.GetBytes(
                    provider + "\0" + Issuer + "\0" + subject
                )
            )
        );

    public async Task<List<AuthenticationAuditRecord>> GrantAuditsAsync()
    {
        await using GrantContext context = F.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .Where(row =>
                row.EventCode.StartsWith("Authentication.ProviderGrant")
            )
            .OrderBy(row => row.OccurredUtcTicks)
            .ToListAsync();
    }

    // The audit codes written so far, each with its count, by name.
    public async Task<SortedDictionary<string, int>> CodesAsync() =>
        new(
            (await GrantAuditsAsync())
                .GroupBy(row =>
                    row.EventCode["Authentication.ProviderGrant".Length..]
                )
                .ToDictionary(group => group.Key, group => group.Count()),
            StringComparer.Ordinal
        );

    public Task<int> PassAsync(int batch = 100) =>
        Store.PassAsync(Revocation, batch, CancellationToken.None);

    public async ValueTask DisposeAsync() => await F.DisposeAsync();
}

// A grant store that records what the routes call, and fails on demand.
internal sealed class RecordingGrantStore : IProviderGrantStore
{
    public List<(
        AuthenticationSubject Subject,
        string? ProviderId
    )> Queued { get; } = [];

    public List<(
        ProviderAccountKey Account,
        AuthenticationSubject Subject
    )> Bound { get; } = [];

    public Exception? Failure { get; set; }

    public Task BindAsync(
        ProviderAccountKey account,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        Bound.Add((account, subject));
        return Failure is null
            ? Task.CompletedTask
            : Task.FromException(Failure);
    }

    public Task QueueRevocationAsync(
        AuthenticationSubject subject,
        string? providerId,
        CancellationToken cancellationToken
    )
    {
        Queued.Add((subject, providerId));
        return Failure is null
            ? Task.CompletedTask
            : Task.FromException(Failure);
    }

    public Task ReplaceAsync(
        ProviderAccountKey account,
        string oauthClientId,
        string token,
        ProviderTokenType type,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;
}
