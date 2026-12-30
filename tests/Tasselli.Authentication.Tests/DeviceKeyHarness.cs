using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;
using AuthenticationContext = Tasselli.Integrations.Tests.StrongAuthenticationTests.AuthenticationContext;

namespace Tasselli.Integrations.Tests;

// The device key service over the SQLite authentication store of the other
// strong authentication suites, with the host seams as doubles.
internal sealed class DeviceKeyHarness : IAsyncDisposable
{
    public const string Client = "ios";

    private readonly List<IDisposable> _keys = [];

    public StrongAuthenticationTests.AuthenticationFixture F { get; }
    public DeviceKeyOptions Options { get; }
    public RecordingLimiter Limiter { get; } = new();
    public FakeAttestation Attestation { get; } = new();
    public FakeActions Actions { get; } = new();
    public RecordingSignals Signals { get; } = new();
    public List<SecurityEvent> Events { get; } = [];
    public AuthenticationActorScope Scope { get; } = new();
    public AuthenticationPolicyEvaluator? Policies { get; set; }
    public TimeSpan AttestationTimeout { get; set; } = TimeSpan.FromSeconds(10);
    public bool ActionsRegistered { get; set; } = true;
    public StrongAuthenticationService Service { get; set; } = null!;

    public DeviceKeyHarness(
        Action<DeviceKeyOptions>? configure = null,
        bool postgres = false
    )
    {
        F = new(postgres);
        Options = new() { Clients = [Client, "android"] };
        configure?.Invoke(Options);
        F.Authority.Actor = F.Authority.Actor with { ClientId = Client };
        F.Authority.Policy = F.Authority.Policy with
        {
            Methods =
                F.Authority.Policy.Methods
                | StrongAuthenticationMethods.DeviceKey,
        };
    }

    public static string BindingOf(AuthenticationActor actor) =>
        actor.SessionBinding;

    public async Task InitializeAsync()
    {
        await F.InitializeAsync();
        // A bootstrap enrollment needs DeviceKey among the allowed factors.
        var identity = new TasselliIdentityOptions();
        identity.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
        Policies = DeviceKeyPolicyTests.Evaluator(F, identity);
        Build();
    }

    // The service as a request scope builds it: after a change of the
    // options, the policies or the doubles.
    public void Build() =>
        Service = Create(
            F.Authority,
            new DeviceKeySupport(
                Options,
                Attestation,
                ActionsRegistered ? Actions : null,
                Limiter,
                Policies
            )
            {
                AttestationTimeout = AttestationTimeout,
                Signals = Signals,
            }
        );

    public StrongAuthenticationService Create(
        IStrongAuthenticationAuthority authority,
        DeviceKeySupport? support,
        IStrongAuthenticationStore? store = null
    ) =>
        new(
            store ?? F.Store,
            authority,
            Microsoft.Extensions.Options.Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = F.Subject.Authority,
                    Issuer = "Test product",
                    Methods =
                        StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Recovery
                        | StrongAuthenticationMethods.Passkey
                        | StrongAuthenticationMethods.DeviceKey,
                }
            ),
            F.Clock,
            Scope,
            [new Observer(Events)]
        )
        {
            DeviceKeys = support,
        };

    public ECDsa NewKey()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _keys.Add(key);
        return key;
    }

    public static string PublicKey(ECDsa key) =>
        Base64Url.EncodeToString(key.ExportSubjectPublicKeyInfo());

    public static string KeyId(ECDsa key) =>
        Base64Url.EncodeToString(
            SHA256.HashData(key.ExportSubjectPublicKeyInfo())
        );

    public static string Sign(ECDsa key, DeviceKeyChallenge challenge) =>
        Sign(key, Message(challenge));

    public static string Sign(ECDsa key, byte[] message) =>
        Base64Url.EncodeToString(
            key.SignData(
                message,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence
            )
        );

    public static byte[] Message(DeviceKeyChallenge challenge) =>
        Base64Url.DecodeFromChars(challenge.Message);

    public static string[] Lines(DeviceKeyChallenge challenge)
    {
        string text = Encoding.ASCII.GetString(Message(challenge));
        return text[..^1].Split('\n');
    }

    public void Elevate() =>
        F.Authority.Actor = F.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.MultiFactor,
        };

    public async Task<DeviceKeyEnrolled> EnrollAsync(
        ECDsa key,
        string name = "iPhone",
        string? replaces = null,
        DeviceKeyAttestationEvidence? attestation = null
    )
    {
        DeviceKeyChallenge challenge =
            await Service.BeginDeviceKeyEnrollmentAsync(name, replaces);
        return await Service.CompleteDeviceKeyEnrollmentAsync(
            challenge.ChallengeId,
            PublicKey(key),
            Sign(key, challenge),
            attestation
        );
    }

    public async Task<AuthenticationAccount> AccountAsync() =>
        (await F.Store.ReadAsync(F.Subject, default))!;

    public async Task<string[]> AuditAsync()
    {
        await using AuthenticationContext context = F.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .Select(row => row.EventCode)
            .ToArrayAsync();
    }

    // The account with a device key written straight to the store.
    public async Task SeedAsync(params DeviceKeyCredential[] keys)
    {
        AuthenticationAccount account = await F.Store.ReadAsync(
            F.Subject,
            default
        ) ?? AuthenticationRules.Empty(F.Subject);
        Assert.True(
            await F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        DeviceKeys = [.. account.DeviceKeys, .. keys],
                    },
                    account.Version,
                    null,
                    F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
    }

    public DeviceKeyCredential Credential(
        ECDsa key,
        string client = Client,
        string name = "iPhone"
    ) =>
        new(
            KeyId(key),
            name,
            PublicKey(key),
            "ES256",
            client,
            F.Clock.GetUtcNow()
        );

    public async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;

    public async ValueTask DisposeAsync()
    {
        foreach (IDisposable key in _keys)
        {
            key.Dispose();
        }
        await F.DisposeAsync();
    }

    private sealed class Observer(List<SecurityEvent> events)
        : ISecurityEventObserver
    {
        public Task OnEventAsync(
            SecurityEvent securityEvent,
            CancellationToken cancellationToken
        )
        {
            events.Add(securityEvent);
            return Task.CompletedTask;
        }
    }
}

internal sealed class RecordingLimiter : IAuthenticationAttemptLimiter
{
    public List<ActionLimitKey> Acquired { get; } = [];
    public bool Full { get; set; }

    // The one limit that is full.
    public string? FullKey { get; set; }

    public Task<Result> TryAcquireAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (Full || keys.Any(key => key.Name == FullKey))
        {
            return Task.FromResult(
                Result.Failure(new RetryAfterError("x", "Too many.", 42))
            );
        }
        lock (Acquired)
        {
            Acquired.AddRange(keys);
        }
        return Task.FromResult(Result.Success());
    }

    public Task ReleaseAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset acquiredAt,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;
}

internal sealed class RecordingSignals : ISecuritySignalWriter
{
    public List<SecuritySignal> Written { get; } = [];

    public bool TryWrite(SecuritySignal signal)
    {
        Written.Add(signal);
        return true;
    }
}

internal sealed class FakeAttestation : IDeviceKeyAttestationRunner
{
    public List<(
        string Client,
        byte[] PublicKey,
        byte[] Message,
        string Format,
        byte[] Evidence
    )> Calls { get; } = [];

    public Func<
        CancellationToken,
        Task<DeviceKeyVerdict>
    > Behavior { get; set; } =
        _ => Task.FromResult(new DeviceKeyVerdict(true, "hardware.strongbox"));

    public async ValueTask<DeviceKeyVerdict> VerifyAsync(
        AuthenticationSubject subject,
        string clientId,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte> message,
        string format,
        ReadOnlyMemory<byte> evidence,
        CancellationToken cancellationToken
    )
    {
        Calls.Add(
            (
                clientId,
                publicKey.ToArray(),
                message.ToArray(),
                format,
                evidence.ToArray()
            )
        );
        return await Behavior(cancellationToken);
    }
}

internal sealed class FakeActions : IActionConfirmationStore
{
    public ActionChallenge? Open { get; set; }
    public List<(string Id, Guid Session)> Asked { get; } = [];

    public static string IdOf(Guid id) => ActionTickets.Selector(id);

    public static ActionChallenge Challenge(
        Guid id,
        Guid session,
        string action = "project.delete"
    ) =>
        new(id, "account", "authority", session, "")
        {
            Action = action,
            RequestDigest = new string('a', 64),
            StateDigest = new string('b', 64),
        };

    public Task<ActionChallenge?> FindChallengeAsync(
        string challengeId,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        Asked.Add((challengeId, sessionId));
        return Task.FromResult(
            Open is { } open
            && open.ChallengeId == challengeId
            && open.SessionId == sessionId
                ? open
                : null
        );
    }

    public Task<ActionIssueOutcome> IssueAsync(
        ActionChallengeRequest request,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();

    public Task<ActionMismatchOutcome> RecordMismatchAsync(
        ActionChallenge challenge,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();

    public Task<ActionTicket?> VerifyAsync(
        ActionChallenge challenge,
        ActionVerification verification,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();

    public Task<ActionTicketLookup> FindTicketAsync(
        string ticket,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();

    public Task RecordRejectedTicketAsync(
        ActionTicketLookup lookup,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();

    public Task<ActionConsumption> ConsumeAsync(
        ActionConsumeRequest request,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();

    public Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => throw new NotSupportedException();
}
