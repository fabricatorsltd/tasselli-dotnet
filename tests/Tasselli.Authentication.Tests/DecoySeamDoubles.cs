using System.Collections.Concurrent;
using System.Collections.Immutable;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// Shared doubles of the detection seams the authentication tests also use:
// an in-memory catalog and a recording observer and writer.
internal sealed class FakeDecoyCatalog : IDecoyCatalog
{
    private readonly ConcurrentDictionary<
        AuthenticationSubject,
        Guid
    > _accounts = new();
    private readonly ConcurrentDictionary<string, Guid> _logins = new(
        StringComparer.Ordinal
    );
    private readonly ConcurrentDictionary<string, DecoyEntry> _credentials =
        new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<Guid, DecoyEntry> _entries = new();

    public int Refreshes { get; private set; }

    // Set to make the fail-closed lookups answer Unavailable, as a catalog
    // whose first load or a shard failed would.
    public bool Unavailable { get; set; }

    // Set to make the login check throw, as a catalog mid-reload might.
    public bool LoginCheckThrows { get; set; }

    // Adds a decoy account entry and returns it.
    public DecoyEntry AddAccount(
        AuthenticationSubject subject,
        string login,
        string placementKey = "tenant.test",
        bool drill = false
    )
    {
        var entry = new DecoyEntry(
            Guid.NewGuid(),
            DecoyKind.Account,
            placementKey,
            1,
            DateTimeOffset.UnixEpoch
        )
        {
            UserId = subject.UserId,
            Login = login,
            Drill = drill,
        };
        _entries[entry.Id] = entry;
        _accounts[subject] = entry.Id;
        _logins[login] = entry.Id;
        return entry;
    }

    // Adds a planted credential entry and returns it.
    public DecoyEntry AddCredential(
        string selector,
        string secret,
        string placementKey = "tenant.test"
    )
    {
        var entry = new DecoyEntry(
            Guid.NewGuid(),
            DecoyKind.Credential,
            placementKey,
            1,
            DateTimeOffset.UnixEpoch
        )
        {
            CredentialSelector = selector,
            PlantedSecret = secret,
        };
        _entries[entry.Id] = entry;
        _credentials[selector] = entry;
        return entry;
    }

    public bool IsDecoySubject(AuthenticationSubject subject) =>
        TryFindAccount(subject, out _);

    public bool TryFindAccount(
        AuthenticationSubject subject,
        out Guid entryId
    ) => _accounts.TryGetValue(subject, out entryId);

    public bool IsDecoyLogin(string login) =>
        LoginCheckThrows
            ? throw new InvalidOperationException("Catalog failure.")
            : TryFindLogin(login, out _);

    public bool TryFindLogin(string login, out Guid entryId) =>
        _logins.TryGetValue(login, out entryId);

    public bool IsDecoyAccountKey(string accountKey) =>
        _accounts.Keys.Any(subject =>
            AuthenticationRules.SubjectKey(subject) == accountKey
        );

    public DecoyEntry? FindCredential(string selector) =>
        _credentials.GetValueOrDefault(selector);

    public DecoyExclusions GetExclusions(string placementKey) =>
        Exclusions(
            _entries.Values.Where(entry => entry.PlacementKey == placementKey)
        );

    public DecoyExclusions GetAllExclusions() => Exclusions(_entries.Values);

    public int Count(
        DecoyKind kind,
        Func<string, bool>? placementFilter = null
    ) =>
        _entries.Values.Count(entry =>
            entry.Kind == kind
            && (placementFilter is null || placementFilter(entry.PlacementKey))
        );

    public Task RefreshAsync(CancellationToken cancellationToken)
    {
        Refreshes++;
        return Task.CompletedTask;
    }

    public Task<DecoyLookup> FindAccountFreshAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        Refreshes++;
        return Task.FromResult(
            Unavailable ? DecoyLookup.Unavailable
            : TryFindAccount(subject, out Guid entryId)
                ? new DecoyLookup(DecoyLookupResult.Decoy, entryId)
            : DecoyLookup.NotDecoy
        );
    }

    public Task<DecoyLookup> FindAccountKeyFreshAsync(
        string accountKey,
        CancellationToken cancellationToken
    )
    {
        Refreshes++;
        return Task.FromResult(
            Unavailable ? DecoyLookup.Unavailable
            : IsDecoyAccountKey(accountKey)
                ? new DecoyLookup(DecoyLookupResult.Decoy)
            : DecoyLookup.NotDecoy
        );
    }

    private static DecoyExclusions Exclusions(IEnumerable<DecoyEntry> entries)
    {
        DecoyEntry[] list = [.. entries];
        return new(
            [
                .. list.Where(e => e.UserId is not null)
                    .Select(e => e.UserId!.Value.ToString("D")),
            ],
            [.. list.Where(e => e.Login is not null).Select(e => e.Login!)],
            [
                .. list.Where(e => e.CredentialSelector is not null)
                    .Select(e => e.CredentialSelector!),
            ],
            [
                .. list.Where(e => e.RecordKey is not null)
                    .Select(e => e.RecordKey!),
            ]
        );
    }
}

// Every lookup throws, as a broken catalog would.
internal sealed class ThrowingDecoyCatalog : IDecoyCatalog
{
    public bool IsDecoySubject(AuthenticationSubject subject) =>
        throw new InvalidOperationException("Catalog failure.");

    public bool TryFindAccount(
        AuthenticationSubject subject,
        out Guid entryId
    ) => throw new InvalidOperationException("Catalog failure.");

    public bool IsDecoyLogin(string login) =>
        throw new InvalidOperationException("Catalog failure.");

    public bool TryFindLogin(string login, out Guid entryId) =>
        throw new InvalidOperationException("Catalog failure.");

    public bool IsDecoyAccountKey(string accountKey) =>
        throw new InvalidOperationException("Catalog failure.");

    public DecoyEntry? FindCredential(string selector) =>
        throw new InvalidOperationException("Catalog failure.");

    public DecoyExclusions GetExclusions(string placementKey) =>
        throw new InvalidOperationException("Catalog failure.");

    public DecoyExclusions GetAllExclusions() =>
        throw new InvalidOperationException("Catalog failure.");

    public int Count(
        DecoyKind kind,
        Func<string, bool>? placementFilter = null
    ) => throw new InvalidOperationException("Catalog failure.");

    public Task RefreshAsync(CancellationToken cancellationToken) =>
        throw new InvalidOperationException("Catalog failure.");

    public Task<DecoyLookup> FindAccountFreshAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("Catalog failure.");

    public Task<DecoyLookup> FindAccountKeyFreshAsync(
        string accountKey,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("Catalog failure.");
}

internal sealed class RecordingAttemptObserver : IAuthenticationAttemptObserver
{
    public ConcurrentQueue<AuthenticationAttempt> Attempts { get; } = new();

    // Throws after recording, to prove the gate swallows it.
    public bool Throw { get; set; }

    public void OnAttempt(AuthenticationAttempt attempt)
    {
        Attempts.Enqueue(attempt);
        if (Throw)
        {
            throw new InvalidOperationException("Observer failure.");
        }
    }
}

internal sealed class RecordingSignalWriter : ISecuritySignalWriter
{
    private int _dropped;

    public ConcurrentQueue<SecuritySignal> Signals { get; } = new();

    // A full queue: TryWrite refuses and counts.
    public bool Full { get; set; }

    public int Dropped => _dropped;

    public bool TryWrite(SecuritySignal signal)
    {
        ArgumentNullException.ThrowIfNull(signal);
        if (Full)
        {
            Interlocked.Increment(ref _dropped);
            return false;
        }
        Signals.Enqueue(signal);
        return true;
    }
}
