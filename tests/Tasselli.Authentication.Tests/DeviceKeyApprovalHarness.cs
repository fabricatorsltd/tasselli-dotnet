using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The approval service (RFC 0011) over an in-memory store or the EF store on
// SQLite or a server. Every session is a service of its own, so two of them can race.
internal sealed class DeviceKeyApprovalHarness : IAsyncDisposable
{
    public const string BrowserBinding = "browser-binding";
    public const string PhoneBinding = "phone-binding";

    private const StrongAuthenticationMethods AllMethods =
        StrongAuthenticationMethods.Totp
        | StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;

    private readonly StrongAuthenticationTests.AuthenticationFixture _f;
    private readonly IStrongAuthenticationStore _inner;
    private readonly DeviceKeySignalState _signalled = new();
    private readonly DeviceKeySignalState _expired = new();

    public StrongAuthenticationTests.TestClock Clock => _f.Clock;
    public AuthenticationSubject Subject => _f.Subject;
    public AuthenticationSubject Stranger { get; } =
        new("cloud", TestUserIds.Of("user-2"));
    public Guid SessionId { get; } = Guid.NewGuid();

    // The sessions a push finds live.
    public HashSet<Guid> LiveSessions { get; } = [];
    public ApprovalStoreProbe Store { get; }
    public ApprovalContinuations Continuations { get; } = new();
    public RecordingLimiter Limiter { get; } = new();
    public RecordingSignals Signals { get; } = new();
    public FakeActions Actions { get; } = new();
    public DeviceKeyOptions DeviceKeys { get; } =
        new() { Clients = ["ios", "android"] };
    public DeviceKeyApprovalOptions Options { get; } =
        new()
        {
            Link = "https://app.example.com/approve",
            Origin = "https://app.example.com",
            // A busy machine never turns a lookup into a failed one.
            LocationTimeout = TimeSpan.FromSeconds(30),
        };
    public TasselliIdentityOptions Identity { get; } = new();
    public StrongAuthenticationMethods Methods { get; set; } = AllMethods;
    public int MaximumAttempts { get; set; } = 5;
    public bool Registered { get; set; } = true;
    public IApproximateLocationResolver? Locations { get; set; }
    public ApprovalPushSupport? Push { get; set; }
    public IPAddress? Requester { get; set; } = IPAddress.Parse("8.8.8.8");
    public AuthenticationPolicy BrowserPolicy { get; set; } =
        Policy(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.DeviceKeyApproval
        );
    public ECDsa Key { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public ECDsa AndroidKey { get; } =
        ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public string KeyId => DeviceKeyHarness.KeyId(Key);
    public StrongAuthenticationService Browser => BrowserOf();
    public StrongAuthenticationService Phone => PhoneOf();

    private DeviceKeyApprovalHarness(ApprovalBackend backend)
    {
        _f = new(postgres: backend == ApprovalBackend.Server);
        _inner =
            backend == ApprovalBackend.Memory
                ? new ApprovalMemoryStore()
                : _f.Store;
        Store = new(_inner);
        Identity.AccountChange.Mode = AccountChangeMode.FreshFactor;
        Identity.Mfa.AllowedFactors |=
            StrongAuthenticationMethods.DeviceKey
            | StrongAuthenticationMethods.DeviceKeyApproval;
    }

    public static async Task<DeviceKeyApprovalHarness> CreateAsync(
        ApprovalBackend backend = ApprovalBackend.Memory
    )
    {
        var h = new DeviceKeyApprovalHarness(backend);
        h.LiveSessions.Add(h.SessionId);
        await h._f.InitializeAsync();
        await h.SeedAsync(
            h.Subject,
            h.Credential(h.Key, "ios"),
            h.Credential(h.AndroidKey, "android")
        );
        return h;
    }

    public DeviceKeyCredential Credential(ECDsa key, string client) =>
        new(
            DeviceKeyHarness.KeyId(key),
            "Phone",
            DeviceKeyHarness.PublicKey(key),
            "ES256",
            client,
            Clock.GetUtcNow()
        );

    public async Task SeedAsync(
        AuthenticationSubject subject,
        params DeviceKeyCredential[] keys
    ) =>
        await ChangeAsync(subject, account =>
            account with
            {
                DeviceKeys = [.. keys],
            }
        );

    // An account write of someone else: a revoke-all, a factor change.
    public async Task ChangeAsync(
        AuthenticationSubject subject,
        Func<AuthenticationAccount, AuthenticationAccount> change
    )
    {
        AuthenticationAccount account = await _inner.ReadAsync(subject, default)
            ?? AuthenticationRules.Empty(subject);
        Assert.True(
            await _inner.TryCommitAsync(
                new(
                    change(account),
                    account.Version,
                    null,
                    Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
    }

    public async Task<AuthenticationAccount> AccountAsync() =>
        (await _inner.ReadAsync(Subject, default))!;

    public Task<AuthenticationChallenge?> RowAsync(string id) =>
        _inner.ReadChallengeAsync(id, default);

    public async Task<string[]> AuditAsync()
    {
        string[] codes;
        if (_inner is ApprovalMemoryStore memory)
        {
            codes = memory.Audit;
        }
        else
        {
            await using StrongAuthenticationTests.AuthenticationContext context =
                _f.Factory.CreateDbContext();
            codes = await context
                .Set<AuthenticationAuditRecord>()
                .Select(row => row.EventCode)
                .ToArrayAsync();
        }
        return [.. codes.Where(code => code != "Test.Seeded")];
    }

    // The opened payload of the row in the database, a consumed one too.
    public async Task<string> PayloadAsync(string id)
    {
        string key = AuthenticationRules.Hash(id);
        await using StrongAuthenticationTests.AuthenticationContext context =
            _f.Factory.CreateDbContext();
        return _f.StateProtector.Unprotect(
            "challenge:" + key,
            await context
                .Set<AuthenticationChallengeRecord>()
                .Where(row => row.Key == key)
                .Select(row => row.ProtectedPayload)
                .SingleAsync()
        );
    }

    // The identity stage of a subject erasure; what it did to the challenges.
    public async Task<SubjectErasureStoreReport> EraseChallengesAsync()
    {
        var scope = new SubjectErasureScope(
            Guid.NewGuid(),
            Subject.Authority,
            Subject.UserId.ToString(),
            AuthenticationRules.SubjectKey(Subject),
            Clock.GetUtcNow()
        );
        SubjectErasureIdentityResult result = await _f.Store.EraseIdentityAsync(
            scope,
            "staff-1",
            await _f.Store.ErasurePreflightAsync(scope, default),
            [],
            default
        );
        return result.Stores.Single(store =>
            store.Store == "authentication_challenges"
        );
    }

    public static string PendingId(AuthenticationSubject subject) =>
        AuthenticationRules.Hash(
            "device-key-approval-pending:cloud\0test-product\0"
                + AuthenticationRules.SubjectKey(subject)
        );

    // The row as the session pruner leaves it: gone.
    public async Task PruneAsync(string id)
    {
        if (_inner is ApprovalMemoryStore memory)
        {
            memory.Remove(id);
            return;
        }
        string key = AuthenticationRules.Hash(id);
        await using StrongAuthenticationTests.AuthenticationContext context =
            _f.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<AuthenticationChallengeRecord>()
                .Where(row => row.Key == key)
                .ExecuteDeleteAsync()
        );
    }

    public static string PointerId(
        string binding = BrowserBinding,
        string application = "test-product"
    ) =>
        AuthenticationRules.Hash(
            "device-key-approval-current:cloud\0" + application + "\0" + binding
        );

    public static AuthenticationPolicy Policy(
        StrongAuthenticationMethods methods,
        AuthenticationAssurance required = AuthenticationAssurance.MultiFactor,
        string application = "test-product"
    ) =>
        new(
            methods,
            required,
            true,
            true,
            TimeSpan.FromMinutes(10),
            application
        );

    public AuthenticationActor Actor(string binding, string? client) =>
        new(
            Subject,
            binding,
            Clock.GetUtcNow(),
            AuthenticationAssurance.Primary,
            0
        )
        {
            ClientId = client,
            SessionId = SessionId,
        };

    public StrongAuthenticationService BrowserOf(
        string binding = BrowserBinding,
        AuthenticationActor? actor = null,
        AuthenticationPolicy? policy = null,
        AuthenticationActorScope? scope = null
    ) =>
        Service(
            actor ?? Actor(binding, null),
            policy ?? BrowserPolicy,
            scope: scope
        );

    // The policy of a native session names no approval method.
    public StrongAuthenticationService PhoneOf(
        string binding = PhoneBinding,
        string client = "ios",
        AuthenticationActor? actor = null,
        AuthenticationPolicy? policy = null
    ) =>
        Service(
            actor ?? Actor(binding, client),
            policy ?? Policy(StrongAuthenticationMethods.Totp)
        );

    public StrongAuthenticationService Service(
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        string authority = "cloud",
        AuthenticationActorScope? scope = null
    )
    {
        var facts = new IdentityFactsSource();
        facts.Principals[Subject] = new(Subject, []);
        IOptions<StrongAuthenticationOptions> strong =
            Microsoft.Extensions.Options.Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = authority,
                    Issuer = "Test product",
                    Methods = Methods,
                    MaximumAttempts = MaximumAttempts,
                }
            );
        var evaluator = new AuthenticationPolicyEvaluator(
            facts,
            Store,
            Microsoft.Extensions.Options.Options.Create(Identity),
            strong,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = authority,
                    ApplicationId = "test-product",
                }
            ),
            Clock
        );
        return new(
            Store,
            new StrongAuthenticationTests.TestAuthority(actor)
            {
                Policy = policy,
            },
            strong,
            Clock,
            scope ?? new()
        )
        {
            DeviceKeys = new(DeviceKeys, null, Actions, Limiter, evaluator)
            {
                Signals = Signals,
                SignalState = _signalled,
                Approvals = Registered
                    ? new(Options, Continuations)
                    {
                        Expired = _expired,
                        Locate = Locations is { } locations
                            ? (address, token) =>
                                locations.ResolveAsync(address, token).AsTask()
                            : null,
                        Push = Push,
                    }
                    : null,
            },
            AccountChanges = new(evaluator),
        };
    }

    public Task<DeviceKeyApprovalStarted> BeginAsync(
        string binding = BrowserBinding,
        string? action = null,
        bool accountChange = false,
        bool wake = true
    ) =>
        BrowserOf(binding)
            .BeginDeviceKeyApprovalStepUpAsync(
                action,
                accountChange,
                Requester,
                wake,
                default
            );

    public Task<DeviceKeyApprovalDetails> OpenAsync(
        string id,
        string binding = PhoneBinding
    ) => PhoneOf(binding).OpenDeviceKeyApprovalAsync(id, default);

    public Task<DeviceKeyChallenge> NumberAsync(
        string id,
        string number,
        string binding = PhoneBinding
    ) =>
        PhoneOf(binding)
            .BeginDeviceKeyApprovalAsync(id, KeyId, number, default);

    public Task SignAsync(DeviceKeyChallenge message, ECDsa? key = null) =>
        Phone.CompleteDeviceKeyApprovalAsync(
            message.ChallengeId,
            DeviceKeyHarness.Sign(key ?? Key, message),
            default
        );

    // The approval up to a state, by the usual steps.
    public async Task<DeviceKeyChallenge?> AdvanceAsync(
        DeviceKeyApprovalStarted started,
        ApprovalStep step
    )
    {
        if (step == ApprovalStep.Pending)
        {
            return null;
        }
        await OpenAsync(started.ApprovalId);
        if (step == ApprovalStep.Opened)
        {
            return null;
        }
        DeviceKeyChallenge message = await NumberAsync(
            started.ApprovalId,
            started.Number
        );
        if (step == ApprovalStep.Approved)
        {
            await SignAsync(message);
        }
        return message;
    }

    public Task<DeviceKeyApprovalPoll> PollAsync(
        string id,
        string binding = BrowserBinding
    ) => BrowserOf(binding).PollDeviceKeyApprovalStepUpAsync(id, default);

    // Every app operation on the id, as the session that opened it would.
    public IEnumerable<Func<Task>> AppOperations(
        string id,
        string number,
        StrongAuthenticationService? phone = null
    )
    {
        StrongAuthenticationService service = phone ?? Phone;
        return
        [
            () => service.OpenDeviceKeyApprovalAsync(id, default),
            () =>
                service.BeginDeviceKeyApprovalAsync(id, KeyId, number, default),
            () =>
                service.CompleteDeviceKeyApprovalAsync(
                    id,
                    DeviceKeyHarness.Sign(Key, [1]),
                    default
                ),
            () => service.RefuseDeviceKeyApprovalAsync(id, false, default),
        ];
    }

    public static async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;

    public static async Task<string?> OutcomeAsync(Func<Task> action)
    {
        try
        {
            await action();
            return null;
        }
        catch (StrongAuthenticationException error)
        {
            return error.Code;
        }
    }

    public static string[] Lines(DeviceKeyChallenge message) =>
        Encoding
            .ASCII.GetString(DeviceKeyHarness.Message(message))[..^1]
            .Split('\n');

    public async ValueTask DisposeAsync()
    {
        Key.Dispose();
        AndroidKey.Dispose();
        await _f.DisposeAsync();
    }
}

// Where the challenges live; Server is the engine TestServer names.
public enum ApprovalBackend
{
    Memory,
    Sqlite,
    Server,
}

internal enum ApprovalStep
{
    Pending,
    Opened,
    Numbered,
    Approved,
}

// Forwards to a store and runs a rival once, right before a conditional write
// of a challenge row: the write was judged and is about to lose.
internal sealed class ApprovalStoreProbe(IStrongAuthenticationStore inner)
    : IStrongAuthenticationStore
{
    public Func<Task>? BeforeUpdate { get; set; }
    public Func<Task>? BeforeReserve { get; set; }

    // Runs once, after the next stored update.
    public Func<Task>? AfterUpdate { get; set; }

    // Runs once, before the next commit of the account.
    public Func<Task>? BeforeCommit { get; set; }

    // The next update is stored and answered as if another write had won.
    public bool LoseNextUpdateAnswer { get; set; }

    public Task<AuthenticationAccount?> ReadAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) => inner.ReadAsync(subject, cancellationToken);

    public Task<AuthenticationAccount?> FindByPasskeyAsync(
        string authority,
        string credentialId,
        CancellationToken cancellationToken
    ) => inner.FindByPasskeyAsync(authority, credentialId, cancellationToken);

    public Task CreateChallengeAsync(
        AuthenticationChallenge challenge,
        CancellationToken cancellationToken
    ) => inner.CreateChallengeAsync(challenge, cancellationToken);

    public Task<AuthenticationChallenge?> ReadChallengeAsync(
        string challengeId,
        CancellationToken cancellationToken
    ) => inner.ReadChallengeAsync(challengeId, cancellationToken);

    public async Task<bool> UpdateChallengeAsync(
        AuthenticationChallenge challenge,
        long expectedVersion,
        DateTimeOffset now,
        string? eventCode,
        CancellationToken cancellationToken
    )
    {
        if (BeforeUpdate is { } rival)
        {
            BeforeUpdate = null;
            await rival();
        }
        bool stored = await inner.UpdateChallengeAsync(
            challenge,
            expectedVersion,
            now,
            eventCode,
            cancellationToken
        );
        if (stored && AfterUpdate is { } next)
        {
            AfterUpdate = null;
            await next();
        }
        if (stored && LoseNextUpdateAnswer)
        {
            LoseNextUpdateAnswer = false;
            return false;
        }
        return stored;
    }

    public async Task<AuthenticationChallenge?> TryReserveAttemptAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    )
    {
        if (BeforeReserve is { } rival)
        {
            BeforeReserve = null;
            await rival();
        }
        return await inner.TryReserveAttemptAsync(
            challenge,
            now,
            maximumAttempts,
            cancellationToken
        );
    }

    public async Task<bool> TryCommitAsync(
        AuthenticationCommit commit,
        CancellationToken cancellationToken
    )
    {
        if (BeforeCommit is { } rival)
        {
            BeforeCommit = null;
            await rival();
        }
        return await inner.TryCommitAsync(commit, cancellationToken);
    }

    public Task RegisterFailureAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    ) =>
        inner.RegisterFailureAsync(
            challenge,
            now,
            maximumAttempts,
            cancellationToken
        );

    public Task<bool> HoldsDeviceKeyAsync(
        string authority,
        string keyId,
        CancellationToken cancellationToken
    ) => inner.HoldsDeviceKeyAsync(authority, keyId, cancellationToken);
}

// The store contract in memory: each member is one atomic step.
internal sealed class ApprovalMemoryStore : IStrongAuthenticationStore
{
    private readonly Lock _gate = new();
    private readonly Dictionary<
        AuthenticationSubject,
        AuthenticationAccount
    > _accounts = [];
    private readonly Dictionary<string, Row> _rows = [];
    private readonly List<string> _audit = [];

    public string[] Audit
    {
        get
        {
            lock (_gate)
            {
                return [.. _audit];
            }
        }
    }

    public void Remove(string id)
    {
        lock (_gate)
        {
            Assert.True(_rows.Remove(id));
        }
    }

    public Task<AuthenticationAccount?> ReadAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        lock (_gate)
        {
            return Task.FromResult(_accounts.GetValueOrDefault(subject));
        }
    }

    public Task<AuthenticationAccount?> FindByPasskeyAsync(
        string authority,
        string credentialId,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task CreateChallengeAsync(
        AuthenticationChallenge challenge,
        CancellationToken cancellationToken
    )
    {
        lock (_gate)
        {
            _rows.Add(challenge.Id, new(challenge));
            return Task.CompletedTask;
        }
    }

    public Task<AuthenticationChallenge?> ReadChallengeAsync(
        string challengeId,
        CancellationToken cancellationToken
    )
    {
        lock (_gate)
        {
            return Task.FromResult(
                _rows.TryGetValue(challengeId, out Row? row)
                && !row.Consumed
                && row.Claim is null
                    ? row.Challenge
                    : null
            );
        }
    }

    public Task<bool> UpdateChallengeAsync(
        AuthenticationChallenge challenge,
        long expectedVersion,
        DateTimeOffset now,
        string? eventCode,
        CancellationToken cancellationToken
    )
    {
        lock (_gate)
        {
            _rows.TryGetValue(challenge.Id, out Row? row);
            bool open =
                expectedVersion == -1
                    ? row is null || row.Challenge.ExpiresAt <= now
                    : row is { Consumed: false, Claim: null }
                        && row.Challenge.Version == expectedVersion
                        && row.Challenge.CreatedAt == challenge.CreatedAt
                        && row.Challenge.ExpiresAt > now;
            if (!open)
            {
                return Task.FromResult(false);
            }
            _rows[challenge.Id] = new(
                challenge with
                {
                    Version = (row?.Challenge.Version ?? -1) + 1,
                }
            );
            if (eventCode is not null)
            {
                _audit.Add(eventCode);
            }
            return Task.FromResult(true);
        }
    }

    public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    )
    {
        lock (_gate)
        {
            if (
                !_rows.TryGetValue(challenge.Id, out Row? row)
                || row.Consumed
                || row.Claim is not null
                || row.Challenge.Version != challenge.Version
                || row.Challenge.ExpiresAt <= now
                || row.Challenge.Attempts >= maximumAttempts
            )
            {
                return Task.FromResult<AuthenticationChallenge?>(null);
            }
            row.Claim = AuthenticationRules.Token();
            row.Challenge = row.Challenge with
            {
                Version = row.Challenge.Version + 1,
                Attempts = row.Challenge.Attempts + 1,
            };
            return Task.FromResult<AuthenticationChallenge?>(
                row.Challenge with
                {
                    ClaimToken = row.Claim,
                }
            );
        }
    }

    public Task<bool> TryCommitAsync(
        AuthenticationCommit commit,
        CancellationToken cancellationToken
    )
    {
        lock (_gate)
        {
            long version = _accounts
                .GetValueOrDefault(commit.Account.Subject)
                ?.Version
                ?? -1;
            Row? row = null;
            if (
                version != commit.ExpectedAccountVersion
                || commit.Challenge is { } challenge
                    && (
                        !_rows.TryGetValue(challenge.Id, out row)
                        || row.Consumed
                        || row.Claim != challenge.ClaimToken
                        || row.Challenge.Version != challenge.Version
                        || row.Challenge.Attempts > commit.MaximumAttempts
                        || row.Challenge.ExpiresAt <= commit.Now
                    )
            )
            {
                return Task.FromResult(false);
            }
            row?.Consumed = true;
            _accounts[commit.Account.Subject] = commit.Account with
            {
                Version = version + 1,
            };
            _audit.Add(commit.EventCode);
            return Task.FromResult(true);
        }
    }

    public Task RegisterFailureAsync(
        AuthenticationChallenge challenge,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    private sealed class Row(AuthenticationChallenge challenge)
    {
        public AuthenticationChallenge Challenge { get; set; } = challenge;
        public string? Claim { get; set; }
        public bool Consumed { get; set; }
    }
}

// The continuations a sign-in approval belongs to; only FindAsync is read.
internal sealed class ApprovalContinuations : ILoginContinuationStore
{
    private readonly ConcurrentDictionary<Guid, LoginContinuation> _rows =
        new();

    public void Set(LoginContinuation continuation) =>
        _rows[continuation.Id] = continuation;

    public void Clear() => _rows.Clear();

    public Task<LoginContinuation?> FindAsync(
        Guid id,
        CancellationToken cancellationToken
    ) => Task.FromResult(_rows.GetValueOrDefault(id));

    public Task CreateAsync(
        LoginContinuation continuation,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<LoginContinuation?> TryReserveAttemptAsync(
        Guid id,
        long version,
        string challengeId,
        string? requestHash,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<bool> TryReleaseRequestAsync(
        Guid id,
        long version,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<bool> TryConsumeAsync(
        Guid id,
        string challengeId,
        string receiptRequestHash,
        string receiptProof,
        DateTimeOffset receiptUntil,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task DiscardAsync(
        Guid id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();
}
