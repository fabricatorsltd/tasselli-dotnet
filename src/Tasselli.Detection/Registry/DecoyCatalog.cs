using System.Collections.Immutable;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection.Crypto;

namespace Tasselli.Detection.Registry;

// The in-memory IDecoyCatalog: lookups read the current DecoySnapshot and
// never perform I/O. RefreshAsync reads the 64 shard versions in one query
// and decrypts only the shards whose version changed; the new snapshot is
// published with one reference swap, and refreshes run one at a time so an
// older snapshot never replaces a newer one. A shard that cannot be read,
// is missing, decrypts under no configured key or carries a lower Version
// than this node already holds (a rollback to an older genuine row) keeps
// its previous entries and version (so the next refresh tries it again)
// and is counted on registry_reloads with outcome failed.
// The first load (InitializeAsync, at host start) refuses to start instead:
// a node that cannot recognize every decoy must not serve logins. A decoy
// account's subject is its UserId under the strong authentication or the
// interactive session authority (a host configures the same value for
// both); account keys are AuthenticationRules.SubjectKey of each.
internal sealed class DecoyCatalog : IDecoyCatalog, IDisposable
{
    private const string Reloaded = "reloaded";
    private const string Failed = "failed";

    private readonly IDecoyRegistryStore _store;
    private readonly IDecoyRegistryCipher _cipher;
    private readonly IOptions<DecoyOptions> _options;
    private readonly IOptions<StrongAuthenticationOptions> _authentication;
    private readonly IOptions<InteractiveSessionOptions> _sessions;
    private readonly ILogger<DecoyCatalog> _logger;
    private readonly SemaphoreSlim _refresh = new(1, 1);
    private DecoySnapshot _snapshot = DecoySnapshot.Empty;

    // The snapshot lookups read now.
    public DecoySnapshot Snapshot => Volatile.Read(ref _snapshot);

    public DecoyCatalog(
        IDecoyRegistryStore store,
        IDecoyRegistryCipher cipher,
        IOptions<DecoyOptions> options,
        IOptions<StrongAuthenticationOptions> authentication,
        IOptions<InteractiveSessionOptions> sessions,
        ILogger<DecoyCatalog> logger
    )
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(authentication);
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(logger);
        _store = store;
        _cipher = cipher;
        _options = options;
        _authentication = authentication;
        _sessions = sessions;
        _logger = logger;
    }

    public bool IsDecoySubject(AuthenticationSubject subject) =>
        Snapshot.TryFindAccount(subject, out _);

    public bool TryFindAccount(
        AuthenticationSubject subject,
        out Guid entryId
    ) => Snapshot.TryFindAccount(subject, out entryId);

    public bool IsDecoyLogin(string login) =>
        Snapshot.TryFindLogin(login, out _);

    public bool TryFindLogin(string login, out Guid entryId) =>
        Snapshot.TryFindLogin(login, out entryId);

    public bool IsDecoyAccountKey(string accountKey) =>
        Snapshot.IsDecoyAccountKey(accountKey);

    public DecoyEntry? FindCredential(string selector) =>
        Snapshot.FindCredential(selector);

    public DecoyExclusions GetExclusions(string placementKey) =>
        Snapshot.GetExclusions(placementKey);

    public DecoyExclusions GetAllExclusions() => Snapshot.GetAllExclusions();

    public int Count(
        DecoyKind kind,
        Func<string, bool>? placementFilter = null
    ) => Snapshot.Count(kind, placementFilter);

    public Task RefreshAsync(CancellationToken cancellationToken) =>
        LoadAsync(strict: false, cancellationToken);

    public Task<DecoyLookup> FindAccountFreshAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        return FreshAsync(
            snapshot =>
                snapshot.TryFindAccount(subject, out Guid entryId)
                    ? new DecoyLookup(DecoyLookupResult.Decoy, entryId)
                    : DecoyLookup.NotDecoy,
            cancellationToken
        );
    }

    public Task<DecoyLookup> FindAccountKeyFreshAsync(
        string accountKey,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(accountKey);
        return FreshAsync(
            snapshot =>
                snapshot.IsDecoyAccountKey(accountKey)
                    ? new DecoyLookup(DecoyLookupResult.Decoy)
                    : DecoyLookup.NotDecoy,
            cancellationToken
        );
    }

    // Creates the 64 shard rows when missing, then loads every shard; any
    // failure throws.
    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        if (
            string.IsNullOrWhiteSpace(_authentication.Value.Authority)
            && string.IsNullOrWhiteSpace(_sessions.Value.Authority)
        )
        {
            throw new InvalidOperationException(
                "Decoys need StrongAuthenticationOptions.Authority or InteractiveSessionOptions.Authority."
            );
        }
        await _store.EnsureShardsAsync(cancellationToken);
        await LoadAsync(strict: true, cancellationToken);
    }

    public void Dispose() => _refresh.Dispose();

    public override string ToString() => "[decoy catalog]";

    // The erasure's lookup: a strict reload first, so a decoy provisioned on
    // another node since the last refresh is found, and any shard that
    // fails (it would keep its old entries) answers Unavailable instead of
    // a possibly stale NotDecoy. Generation 0 is the empty snapshot before
    // the first load.
    private async Task<DecoyLookup> FreshAsync(
        Func<DecoySnapshot, DecoyLookup> find,
        CancellationToken cancellationToken
    )
    {
        if (Snapshot.Generation == 0)
        {
            return DecoyLookup.Unavailable;
        }
        try
        {
            await LoadAsync(strict: true, cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return DecoyLookup.Unavailable;
        }
        return find(Snapshot);
    }

    private async Task LoadAsync(
        bool strict,
        CancellationToken cancellationToken
    )
    {
        await _refresh.WaitAsync(cancellationToken);
        try
        {
            DecoySnapshot current = Snapshot;
            ImmutableArray<long> versions;
            try
            {
                versions = await _store.ReadVersionsAsync(cancellationToken);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                DetectionTelemetry.RegistryReloads.Add(
                    1,
                    new KeyValuePair<string, object?>("outcome", Failed)
                );
                throw;
            }
            var shards = current.Shards.ToBuilder();
            List<int> changed = [];
            for (int id = 0; id < shards.Count; id++)
            {
                long version = id < versions.Length ? versions[id] : -1;
                if (version < 0 || version < shards[id].Version)
                {
                    // A missing row or a rollback: keep what this node knew.
                    Fail(strict, id);
                }
                else if (version != shards[id].Version)
                {
                    changed.Add(id);
                }
            }
            if (changed.Count == 0)
            {
                return;
            }
            ImmutableArray<RegistryShard> rows;
            try
            {
                rows = await _store.ReadShardsAsync(changed, cancellationToken);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                DetectionTelemetry.RegistryReloads.Add(
                    1,
                    new KeyValuePair<string, object?>("outcome", Failed)
                );
                throw;
            }
            var read = new HashSet<int>();
            foreach (RegistryShard row in rows)
            {
                if (
                    row.ShardId < 0
                    || row.ShardId >= shards.Count
                    || !changed.Contains(row.ShardId)
                    || !read.Add(row.ShardId)
                )
                {
                    continue;
                }
                if (row.Version < shards[row.ShardId].Version)
                {
                    Fail(strict, row.ShardId);
                }
                else if (Open(row) is { } entries)
                {
                    shards[row.ShardId] = new(
                        row.ShardId,
                        row.KeyId,
                        row.Version,
                        entries
                    );
                    DetectionTelemetry.RegistryReloads.Add(
                        1,
                        new KeyValuePair<string, object?>("outcome", Reloaded)
                    );
                }
                else
                {
                    Fail(strict, row.ShardId);
                }
            }
            foreach (int id in changed.Where(id => !read.Contains(id)))
            {
                Fail(strict, id);
            }
            DecoyOptions options = _options.Value;
            Volatile.Write(
                ref _snapshot,
                DecoySnapshot.Build(
                    shards.MoveToImmutable(),
                    [
                        _authentication.Value.Authority,
                        _sessions.Value.Authority,
                    ],
                    options.MaxPerPlacement,
                    options.MaxGlobalExclusion,
                    current.Generation + 1
                )
            );
        }
        finally
        {
            _refresh.Release();
        }
    }

    // Null when the shard does not decrypt or decode under its stored key
    // id and version.
    private ImmutableArray<DecoyEntry>? Open(RegistryShard row)
    {
        byte[]? json = null;
        try
        {
            json = _cipher.Decrypt(
                row.ShardId,
                row.KeyId,
                row.Version,
                row.Ciphertext
            );
            return RegistryPlaintext.Decode(json);
        }
        catch (Exception exception)
            when (exception is CryptographicException or FormatException)
        {
            return null;
        }
        finally
        {
            if (json is not null)
            {
                CryptographicOperations.ZeroMemory(json);
            }
        }
    }

    private void Fail(bool strict, int shardId)
    {
        DetectionTelemetry.RegistryReloads.Add(
            1,
            new KeyValuePair<string, object?>("outcome", Failed)
        );
        if (strict)
        {
            throw new InvalidOperationException(
                "The decoy registry shard "
                    + shardId
                    + " could not be read with the configured decoy keys."
            );
        }
        _logger.LogWarning(
            "The decoy registry shard {ShardId} could not be read; its previous entries stay in use.",
            shardId
        );
    }
}
