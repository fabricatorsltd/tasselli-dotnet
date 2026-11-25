using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Security.Cryptography;
using Fabricators.Application.Security.Credentials;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Detection.Crypto;
using Fabricators.Detection.Registry;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Decoys;

// Provisions, retires, rekeys and exports decoys (design 5.1, 5.2, 5.5).
//
// Registry writes: every change reads its shard row fresh, refuses a row
// whose Version is lower than the one this node's catalog already read (a
// rollback) and a row that does not decrypt under the current or a retired
// key (an unknown key or tampering), applies the change, seals it under
// the current key for Version + 1 and swaps it in with the store's CAS,
// retrying a lost race a bounded number of times
// (Detection.RegistryConflict). Only the CAS result decides an outcome,
// never a value a lost attempt computed. Writes of this process run one at
// a time; lookups always scan the whole snapshot, never only ShardOf.
//
// Entry states (DecoyGeneration): Planned, Created, Retiring, Detached.
//
// Accounts: EnsureAccountsAsync writes the missing entries at once, each
// planned at a random time within ProvisionSpread and never earlier than
// one RefreshInterval from now, so every node knows a decoy before its
// product rows exist. The user id is formatted for that planned time, so
// the product rows must appear at it: the provisioning job wakes at the
// earliest planned time and claims an entry by CAS only within
// ClaimTolerance of it (from ClaimLead before it, then waiting for the exact
// time before writing a row); a later claim plans the decoy again with a new id,
// new values and a new future time, so no row is ever created with an
// older time inside its id. Nothing is backdated. A decoy's values come
// from the seed of (placement, "account", 1, index), the index taken from
// the entry id, so its persona can be derived again when it is retired.
//
// Credentials: the selector and secret are drawn at random, stored only
// inside the registry entry and returned once per call. With
// CreateCredentialRow the product row is created by the job one
// RefreshInterval later; it stores the hash of a different random secret,
// so a catalog miss never lets the planted secret authenticate.
//
// Retirement marks the entry Retiring by CAS, deletes the product rows,
// then removes the entry. A node that created rows reads its shard again
// afterwards and, when the entry is retiring or gone, deletes the rows it
// just created itself, so a retirement that overlaps a creation never
// leaves rows behind. The job also resumes retirements and retires
// accounts left without a password (a node stopped mid creation).
//
// Rekey: only after every node ran one RefreshInterval with the new key
// current and the old one retired (this process checks its own uptime; the
// operator confirms the fleet and pauses provisioning and retirement). It
// copies each entry into the shard of the new key before it removes the
// old copy, so no refresh ever misses a decoy, then refreshes and refuses
// unless every shard is under the current key; only then may the old key
// be dropped.
internal sealed partial class DecoyProvisioner : IDecoyProvisioner, IDisposable
{
    // How late after its planned time a decoy account may still be created.
    public static readonly TimeSpan ClaimTolerance = TimeSpan.FromSeconds(1);

    // How early a decoy is claimed, so its rows can be written at the
    // planned time itself.
    public static readonly TimeSpan ClaimLead = TimeSpan.FromSeconds(1);

    private const int ValueGeneration = 1;
    private const string AccountSeed = "account";
    private const string CredentialSeed = "credential";
    private const int WriteAttempts = 8;
    private const int DrawAttempts = 8;
    private const int PasswordAttempts = 5;
    private const int MaximumLabelLength = 200;

    private static readonly TimeSpan OrphanGrace = TimeSpan.FromHours(1);
    private static readonly TimeSpan OrphanWindow = TimeSpan.FromDays(1);
    private static readonly TimeSpan MaintenanceInterval = TimeSpan.FromMinutes(
        10
    );

    private static readonly SearchValues<char> PlacementCharacters =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789._-");

    private static readonly ImmutableArray<int> CredentialDays =
    [
        30,
        90,
        180,
        365,
    ];

    private static readonly ImmutableArray<string> CredentialNames =
    [
        "ci-deploy",
        "build-agent",
        "backup-job",
        "data-sync",
        "reporting",
        "monitoring",
        "integration",
        "release-pipeline",
        "nightly-export",
        "service-account",
    ];

    private readonly DecoyCatalog _catalog;
    private readonly IDecoyRegistryStore _store;
    private readonly IDecoyRegistryCipher _cipher;
    private readonly IServiceScopeFactory _scopes;
    private readonly IOptions<DecoyOptions> _options;
    private readonly IOptions<StrongAuthenticationOptions> _authentication;
    private readonly IOptions<CredentialOptions> _credentials;
    private readonly TimeProvider _clock;
    private readonly ILogger<DecoyProvisioner> _logger;
    private readonly DecoyValueGenerator _values;
    private readonly DateTimeOffset _started;
    private readonly SemaphoreSlim _writes = new(1, 1);
    private readonly ConcurrentDictionary<Guid, bool> _confirmed = new();
    private DateTimeOffset _maintained = DateTimeOffset.MinValue;

    // Waits until the instant on this provisioner's clock; a seam for tests.
    internal Func<
        DateTimeOffset,
        CancellationToken,
        Task
    > WaitUntil { get; set; }

    public DecoyProvisioner(
        DecoyCatalog catalog,
        IDecoyRegistryStore store,
        IDecoyRegistryCipher cipher,
        IServiceScopeFactory scopes,
        IOptions<DecoyOptions> options,
        IOptions<StrongAuthenticationOptions> authentication,
        IOptions<CredentialOptions> credentials,
        TimeProvider clock,
        ILogger<DecoyProvisioner> logger
    )
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(scopes);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(authentication);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(logger);
        _catalog = catalog;
        _store = store;
        _cipher = cipher;
        _scopes = scopes;
        _options = options;
        _authentication = authentication;
        _credentials = credentials;
        _clock = clock;
        _logger = logger;
        // Seeds and credentials only; passwords use the subject's policy.
        _values = new DecoyValueGenerator(
            options.Value.Key,
            new PasswordPolicy(
                DecoyValueGenerator.RandomPasswordLength,
                DecoyValueGenerator.RandomPasswordLength
            )
        );
        _started = clock.GetUtcNow();
        WaitUntil = (instant, token) =>
            instant > _clock.GetUtcNow()
                ? Task.Delay(instant - _clock.GetUtcNow(), _clock, token)
                : Task.CompletedTask;
    }

    public async Task<ImmutableArray<DecoyEntry>> EnsureAccountsAsync(
        string placementKey,
        int count,
        CancellationToken cancellationToken
    )
    {
        Placement(placementKey);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        DecoyOptions options = _options.Value;
        if (count > options.MaxPerPlacement)
        {
            throw new InvalidOperationException(DetectionErrors.PlacementFull);
        }
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        IDecoyPersonaSource persona =
            scope.ServiceProvider.GetRequiredService<IDecoyPersonaSource>();
        IDecoyAccountWriter writer =
            scope.ServiceProvider.GetRequiredService<IDecoyAccountWriter>();
        DecoyDomainMode mode = Mode(persona, placementKey);
        await _catalog.RefreshAsync(cancellationToken);
        DateTimeOffset limit = _clock.GetUtcNow() - OrphanGrace;
        await RetireOrphansAsync(
            [
                .. _catalog
                    .Snapshot.EntriesOf(placementKey)
                    .Where(entry =>
                        Orphan(entry, DateTimeOffset.MinValue, limit)
                    ),
            ],
            scope,
            cancellationToken
        );
        await _writes.WaitAsync(cancellationToken);
        try
        {
            DateTimeOffset now = _clock.GetUtcNow();
            await UpdateShardAsync(
                _cipher.ShardOf(placementKey),
                entries =>
                {
                    int missing =
                        count
                        - Existing(entries, placementKey, DecoyKind.Account);
                    if (missing <= 0)
                    {
                        return null;
                    }
                    var next = entries.ToBuilder();
                    var taken = new HashSet<string>(StringComparer.Ordinal);
                    for (int i = 0; i < missing; i++)
                    {
                        next.Add(
                            Plan(
                                placementKey,
                                mode,
                                now,
                                persona,
                                writer,
                                taken
                            )
                        );
                    }
                    return next.ToImmutable();
                },
                cancellationToken
            );
        }
        finally
        {
            _writes.Release();
        }
        return
        [
            .. _catalog
                .Snapshot.EntriesOf(placementKey)
                .Where(entry => entry.Kind == DecoyKind.Account),
        ];
    }

    public async Task<PlantedCredential> IssueCredentialAsync(
        string placementKey,
        CredentialKind kind,
        string label,
        CancellationToken cancellationToken
    )
    {
        Placement(placementKey);
        if (!Enum.IsDefined(kind))
        {
            throw new ArgumentOutOfRangeException(nameof(kind));
        }
        ArgumentNullException.ThrowIfNull(label);
        if (
            label.Length is 0 or > MaximumLabelLength
            || label.Any(char.IsControl)
        )
        {
            throw new ArgumentException(
                "A label is 1 to 200 characters without control characters.",
                nameof(label)
            );
        }
        DecoyOptions options = _options.Value;
        (string selector, string secret) = _values.Credential(kind);
        DateTimeOffset now = _clock.GetUtcNow();
        // With a product row, the row follows one RefreshInterval later,
        // once every node knows the selector.
        var entry = new DecoyEntry(
            Guid.NewGuid(),
            DecoyKind.Credential,
            placementKey,
            options.CreateCredentialRow
                ? DecoyGeneration.Planned
                : DecoyGeneration.Detached,
            options.CreateCredentialRow ? now + options.RefreshInterval : now
        )
        {
            CredentialSelector = selector,
            PlantedSecret = secret,
            Label = label,
        };
        await _writes.WaitAsync(cancellationToken);
        try
        {
            await _catalog.RefreshAsync(cancellationToken);
            await UpdateShardAsync(
                _cipher.ShardOf(placementKey),
                entries =>
                    Existing(entries, placementKey, DecoyKind.Credential)
                    >= options.MaxPerPlacement
                        ? throw new InvalidOperationException(
                            DetectionErrors.PlacementFull
                        )
                        : entries.Add(entry),
                cancellationToken
            );
        }
        finally
        {
            _writes.Release();
        }
        return new PlantedCredential(entry.Id, secret);
    }

    public async Task<PlantedCredential> RedisplayCredentialAsync(
        Guid entryId,
        CancellationToken cancellationToken
    )
    {
        await _catalog.RefreshAsync(cancellationToken);
        return
            _catalog.Snapshot.Find(entryId)
                is {
                    Kind: DecoyKind.Credential,
                    PlantedSecret: { Length: > 0 } secret,
                }
            ? new PlantedCredential(entryId, secret)
            : throw new ArgumentException(
                "No planted credential has this id.",
                nameof(entryId)
            );
    }

    // Unknown ids are ignored, so a repeated retirement is harmless.
    public async Task RetireAsync(
        Guid entryId,
        CancellationToken cancellationToken
    )
    {
        await _catalog.RefreshAsync(cancellationToken);
        if (_catalog.Snapshot.Find(entryId) is { } entry)
        {
            await RetireAsync(entry, cancellationToken);
        }
    }

    public async Task RekeyAsync(CancellationToken cancellationToken)
    {
        if (_clock.GetUtcNow() - _started < _options.Value.RefreshInterval)
        {
            throw new InvalidOperationException(
                DetectionErrors.RegistryConflict
                    + ": RekeyAsync runs only after every node ran one RefreshInterval with the new decoy key current and the old one retired."
            );
        }
        await _writes.WaitAsync(cancellationToken);
        try
        {
            await _catalog.RefreshAsync(cancellationToken);
            ILookup<int, DecoyEntry> targets = (
                await ReadAllAsync(cancellationToken)
            ).ToLookup(entry => _cipher.ShardOf(entry.PlacementKey));
            for (int id = 0; id < DecoyRegistryCipher.ShardCount; id++)
            {
                ImmutableArray<DecoyEntry> moved = [.. targets[id]];
                await UpdateShardAsync(
                    id,
                    entries =>
                        entries.AddRange(
                            moved.Where(entry =>
                                !entries.Any(held => held.Id == entry.Id)
                            )
                        ),
                    cancellationToken
                );
            }
            for (int id = 0; id < DecoyRegistryCipher.ShardCount; id++)
            {
                int shardId = id;
                await UpdateShardAsync(
                    shardId,
                    entries =>
                        entries.All(entry =>
                            _cipher.ShardOf(entry.PlacementKey) == shardId
                        )
                            ? null
                            : entries.RemoveAll(entry =>
                                _cipher.ShardOf(entry.PlacementKey) != shardId
                            ),
                    cancellationToken
                );
            }
            await _catalog.RefreshAsync(cancellationToken);
            if (!_catalog.Snapshot.AllShardsUnder(_cipher.CurrentKeyId))
            {
                throw Conflict(
                    "a shard is still under another key; keep the old key retired"
                );
            }
        }
        finally
        {
            _writes.Release();
        }
    }

    public async Task ExportRegistryAsync(
        Stream output,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(output);
        await _catalog.RefreshAsync(cancellationToken);
        byte[] json = RegistryPlaintext.Encode(
            await ReadAllAsync(cancellationToken)
        );
        try
        {
            await RegistryEscrow.WriteAsync(
                output,
                json,
                _options.Value.EscrowRecipients,
                cancellationToken
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    // The earliest planned time of any entry; the job wakes then.
    public DateTimeOffset? NextDue()
    {
        DateTimeOffset? next = null;
        foreach (DecoyEntry entry in _catalog.Snapshot.Entries)
        {
            if (
                entry.Generation == DecoyGeneration.Planned
                && (next is null || entry.CreatedAt < next)
            )
            {
                next = entry.CreatedAt;
            }
        }
        return next;
    }

    // One pass of the provisioning job: creates the rows of every due
    // planned entry, plans late accounts again, then (every few minutes)
    // resumes stopped retirements and retires accounts left without a
    // password.
    public async Task RunDueAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _clock.GetUtcNow();
        foreach (
            DecoyEntry entry in _catalog.Snapshot.Entries.Where(entry =>
                entry.Generation == DecoyGeneration.Planned
                && entry.CreatedAt <= now + ClaimLead
            )
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                if (
                    entry.Kind == DecoyKind.Account
                    && _clock.GetUtcNow() - entry.CreatedAt > ClaimTolerance
                )
                {
                    await ReplanAsync(entry, cancellationToken);
                }
                else
                {
                    await CreateAsync(entry, cancellationToken);
                }
            }
            catch (Exception exception)
                when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "A decoy could not be provisioned ({Failure}).",
                    exception.GetType().Name
                );
            }
        }
        if (_clock.GetUtcNow() - _maintained >= MaintenanceInterval)
        {
            await MaintainAsync(cancellationToken);
        }
    }

    public void Dispose()
    {
        _writes.Dispose();
        _drill.Dispose();
        _values.Dispose();
    }

    public override string ToString() => "[decoy provisioner]";

    // The seed index of an entry, from its random id.
    internal static int Index(Guid entryId)
    {
        Span<byte> bytes = stackalloc byte[16];
        entryId.TryWriteBytes(bytes);
        return BinaryPrimitives.ReadInt32LittleEndian(bytes) & int.MaxValue;
    }

    private async Task MaintainAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _clock.GetUtcNow();
        _maintained = now;
        DateTimeOffset limit = now - OrphanGrace;
        foreach (
            DecoyEntry entry in _catalog.Snapshot.Entries.Where(entry =>
                entry.Generation == DecoyGeneration.Retiring
                && entry.CreatedAt < limit
            )
        )
        {
            try
            {
                await RetireAsync(entry, cancellationToken);
            }
            catch (Exception exception)
                when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "A decoy retirement could not be resumed ({Failure}).",
                    exception.GetType().Name
                );
            }
        }
        DecoyEntry[] candidates =
        [
            .. _catalog.Snapshot.Entries.Where(entry =>
                Orphan(entry, now - OrphanWindow, limit)
            ),
        ];
        if (candidates.Length > 0)
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            await RetireOrphansAsync(candidates, scope, cancellationToken);
        }
    }

    private bool Orphan(
        DecoyEntry entry,
        DateTimeOffset after,
        DateTimeOffset before
    ) =>
        entry.Kind == DecoyKind.Account
        && entry.Generation == DecoyGeneration.Created
        && entry.UserId is not null
        && entry.CreatedAt >= after
        && entry.CreatedAt < before
        && !_confirmed.ContainsKey(entry.Id);

    // Created accounts that still have no password an hour after their
    // creation time: a node stopped between the claim and the password.
    private async Task RetireOrphansAsync(
        DecoyEntry[] candidates,
        AsyncServiceScope scope,
        CancellationToken cancellationToken
    )
    {
        if (candidates.Length == 0)
        {
            return;
        }
        PasswordCredentialService passwords =
            scope.ServiceProvider.GetRequiredService<PasswordCredentialService>();
        foreach (DecoyEntry entry in candidates)
        {
            if (
                await passwords.HasPasswordAsync(
                    Subject(entry.UserId!),
                    cancellationToken
                )
            )
            {
                _confirmed.TryAdd(entry.Id, true);
            }
            else
            {
                await RetireAsync(entry, cancellationToken);
            }
        }
    }

    // A planned account found too late: its id carries a time that has
    // passed, so it is replaced by a new plan (new id, values and time).
    private async Task ReplanAsync(
        DecoyEntry late,
        CancellationToken cancellationToken
    )
    {
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        IDecoyPersonaSource persona =
            scope.ServiceProvider.GetRequiredService<IDecoyPersonaSource>();
        IDecoyAccountWriter writer =
            scope.ServiceProvider.GetRequiredService<IDecoyAccountWriter>();
        bool replanned = false;
        try
        {
            DecoyDomainMode mode = Mode(persona, late.PlacementKey);
            await _writes.WaitAsync(cancellationToken);
            try
            {
                ImmutableArray<int> shards = ShardsHolding(late.Id);
                if (shards.IsEmpty)
                {
                    return;
                }
                DateTimeOffset now = _clock.GetUtcNow();
                replanned = await UpdateShardAsync(
                    shards[0],
                    entries =>
                    {
                        int index = IndexOf(
                            entries,
                            late.Id,
                            DecoyGeneration.Planned
                        );
                        return index < 0
                            ? null
                            : entries
                                .RemoveAt(index)
                                .Add(
                                    Plan(
                                        late.PlacementKey,
                                        mode,
                                        now,
                                        persona,
                                        writer,
                                        new HashSet<string>(
                                            StringComparer.Ordinal
                                        )
                                    )
                                );
                    },
                    cancellationToken
                );
                if (replanned)
                {
                    foreach (int shardId in shards.Skip(1))
                    {
                        await UpdateShardAsync(
                            shardId,
                            entries =>
                                IndexOf(
                                    entries,
                                    late.Id,
                                    DecoyGeneration.Planned
                                )
                                    is var index
                                && index >= 0
                                    ? entries.RemoveAt(index)
                                    : null,
                            cancellationToken
                        );
                    }
                }
            }
            finally
            {
                _writes.Release();
            }
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // A plan that can no longer be made (a refused domain, a mode
            // that now needs AllNodesConfirmed) is dropped, not retried.
            await RetireAsync(late, CancellationToken.None);
            throw;
        }
    }

    private async Task CreateAsync(
        DecoyEntry planned,
        CancellationToken cancellationToken
    )
    {
        DecoyEntry? claimed = null;
        ImmutableArray<int> shards;
        await _writes.WaitAsync(cancellationToken);
        try
        {
            shards = ShardsHolding(planned.Id);
            if (shards.IsEmpty)
            {
                return;
            }
            // The CAS of the first copy decides; a copy a rekey left in
            // another shard then takes the same claim.
            DateTimeOffset now = _clock.GetUtcNow();
            DecoyEntry? candidate = null;
            bool won = await UpdateShardAsync(
                shards[0],
                entries =>
                {
                    candidate = null;
                    int index = IndexOf(
                        entries,
                        planned.Id,
                        DecoyGeneration.Planned
                    );
                    if (index < 0)
                    {
                        return null;
                    }
                    candidate = entries[index] with
                    {
                        Generation = DecoyGeneration.Created,
                        CreatedAt =
                            entries[index].CreatedAt > now
                                ? entries[index].CreatedAt
                                : now,
                    };
                    return entries.SetItem(index, candidate);
                },
                cancellationToken
            );
            if (!won || candidate is null)
            {
                return;
            }
            claimed = candidate;
            foreach (int shardId in shards.Skip(1))
            {
                await UpdateShardAsync(
                    shardId,
                    entries =>
                        IndexOf(entries, planned.Id, DecoyGeneration.Planned)
                            is var index
                        && index >= 0
                            ? entries.SetItem(index, claimed)
                            : null,
                    cancellationToken
                );
            }
        }
        finally
        {
            _writes.Release();
        }
        // Claimed up to ClaimLead early: the rows appear at the planned
        // time, the time inside the user id.
        await WaitUntil(claimed.CreatedAt, cancellationToken);
        try
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            IServiceProvider services = scope.ServiceProvider;
            IDecoyAccountWriter writer =
                services.GetRequiredService<IDecoyAccountWriter>();
            if (claimed.Kind == DecoyKind.Account)
            {
                await writer.CreateAsync(
                    Spec(
                        claimed,
                        services.GetRequiredService<IDecoyPersonaSource>()
                    ),
                    cancellationToken
                );
                await SetPasswordAsync(
                    services,
                    Subject(claimed.UserId!),
                    cancellationToken
                );
                _confirmed.TryAdd(claimed.Id, true);
            }
            else
            {
                await writer.CreateCredentialAsync(
                    CredentialRow(claimed, writer, claimed.CreatedAt),
                    cancellationToken
                );
            }
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            if (claimed.Kind == DecoyKind.Account)
            {
                await RetireAsync(claimed, CancellationToken.None);
            }
            else
            {
                // The secret may already be planted: keep recognizing it,
                // without a product row.
                await DetachAsync(claimed, CancellationToken.None);
            }
            throw;
        }
        // A retirement that overlapped the creation already deleted what
        // existed then; delete what this node created after it.
        if (
            !await StillCreatedAsync(claimed.Id, shards, CancellationToken.None)
        )
        {
            await DeleteRowsAsync(claimed, CancellationToken.None);
        }
    }

    private async Task<bool> StillCreatedAsync(
        Guid entryId,
        ImmutableArray<int> shards,
        CancellationToken cancellationToken
    )
    {
        foreach (
            RegistryShard row in await _store.ReadShardsAsync(
                shards,
                cancellationToken
            )
        )
        {
            if (
                Open(row)
                    .Any(entry =>
                        entry.Id == entryId
                        && entry.Generation == DecoyGeneration.Created
                    )
            )
            {
                return true;
            }
        }
        return false;
    }

    private async Task SetPasswordAsync(
        IServiceProvider services,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        DecoyOptions options = _options.Value;
        PasswordCredentialService passwords =
            services.GetRequiredService<PasswordCredentialService>();
        PasswordPolicyChecker policy =
            services.GetRequiredService<PasswordPolicyChecker>();
        using var values = new DecoyValueGenerator(
            options.Key,
            await policy.PolicyAsync(subject, cancellationToken)
        );
        for (int attempt = 1; ; attempt++)
        {
            string password = options.Crackable
                ? Crackable(values)
                : values.RandomPassword();
            try
            {
                // A refused candidate writes nothing, so a redraw leaves no
                // trace.
                await passwords.SetPasswordAsync(
                    subject,
                    password,
                    options.ProvisioningActorKey,
                    cancellationToken: cancellationToken
                );
                return;
            }
            catch (PasswordPolicyException) when (attempt < PasswordAttempts)
            { }
        }
    }

    private static string Crackable(DecoyValueGenerator values)
    {
        byte[] seed = RandomNumberGenerator.GetBytes(32);
        try
        {
            return values.CrackablePassword(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    // Marks the entry Retiring, deletes its product rows, then removes it.
    // A planned or detached entry has no rows; marking it first stops any
    // claim of it.
    private async Task RetireAsync(
        DecoyEntry entry,
        CancellationToken cancellationToken
    )
    {
        (int? previous, DecoyEntry? marked) = await MarkRetiringAsync(
            entry.Id,
            cancellationToken
        );
        if (previous is null || marked is null)
        {
            return;
        }
        if (previous is DecoyGeneration.Created or DecoyGeneration.Retiring)
        {
            await DeleteRowsAsync(marked, cancellationToken);
        }
        await RemoveAsync(entry.Id, cancellationToken);
    }

    // The state the entry had before (from the first copy written), or
    // null when no copy exists any more.
    private async Task<(int? Previous, DecoyEntry? Marked)> MarkRetiringAsync(
        Guid entryId,
        CancellationToken cancellationToken
    )
    {
        await _writes.WaitAsync(cancellationToken);
        try
        {
            int? previous = null;
            DecoyEntry? marked = null;
            DateTimeOffset now = _clock.GetUtcNow();
            foreach (int shardId in ShardsHolding(entryId))
            {
                int? seen = null;
                DecoyEntry? next = null;
                bool written = await UpdateShardAsync(
                    shardId,
                    entries =>
                    {
                        seen = null;
                        next = null;
                        int index = IndexOf(entries, entryId, null);
                        if (index < 0)
                        {
                            return null;
                        }
                        seen = entries[index].Generation;
                        next = entries[index] with
                        {
                            Generation = DecoyGeneration.Retiring,
                            CreatedAt = now,
                        };
                        return entries.SetItem(index, next);
                    },
                    cancellationToken
                );
                if (written)
                {
                    // Rows may exist when any copy was created.
                    previous =
                        previous == DecoyGeneration.Created ? previous
                        : seen == DecoyGeneration.Created ? seen
                        : previous ?? seen;
                    marked ??= next;
                }
            }
            return (previous, marked);
        }
        finally
        {
            _writes.Release();
        }
    }

    // Revokes the account's intents and deletes the product rows; may run
    // twice for the same rows (port obligation).
    private async Task DeleteRowsAsync(
        DecoyEntry entry,
        CancellationToken cancellationToken
    )
    {
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        IServiceProvider services = scope.ServiceProvider;
        IDecoyAccountWriter writer =
            services.GetRequiredService<IDecoyAccountWriter>();
        if (entry is { Kind: DecoyKind.Account, UserId: { } userId })
        {
            AuthenticationSubject subject = Subject(userId);
            if (services.GetService<OneTimeIntentService>() is { } intents)
            {
                try
                {
                    await intents.RevokeForSubjectAsync(
                        subject,
                        null,
                        cancellationToken
                    );
                }
                catch (NotSupportedException)
                {
                    DetectionTelemetry.RetireRevocationUnsupported.Add(1);
                }
            }
            await writer.DeleteAsync(
                Spec(entry, services.GetRequiredService<IDecoyPersonaSource>()),
                cancellationToken
            );
        }
        else if (
            entry is
            { Kind: DecoyKind.Credential, CredentialSelector: { } selector }
        )
        {
            await writer.DeleteCredentialAsync(selector, cancellationToken);
        }
    }

    // A credential whose product row failed: the row is deleted if any
    // part of it was written and the entry stays, without a row.
    private async Task DetachAsync(
        DecoyEntry entry,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await DeleteRowsAsync(entry, cancellationToken);
        }
        finally
        {
            await _writes.WaitAsync(cancellationToken);
            try
            {
                foreach (int shardId in ShardsHolding(entry.Id))
                {
                    await UpdateShardAsync(
                        shardId,
                        entries =>
                            IndexOf(entries, entry.Id, DecoyGeneration.Created)
                                is var index
                            && index >= 0
                                ? entries.SetItem(
                                    index,
                                    entries[index] with
                                    {
                                        Generation = DecoyGeneration.Detached,
                                    }
                                )
                                : null,
                        cancellationToken
                    );
                }
            }
            finally
            {
                _writes.Release();
            }
        }
    }

    private async Task RemoveAsync(
        Guid entryId,
        CancellationToken cancellationToken
    )
    {
        await _writes.WaitAsync(cancellationToken);
        try
        {
            foreach (int shardId in ShardsHolding(entryId))
            {
                await UpdateShardAsync(
                    shardId,
                    entries =>
                        entries.Any(entry => entry.Id == entryId)
                            ? entries.RemoveAll(entry => entry.Id == entryId)
                            : null,
                    cancellationToken
                );
            }
        }
        finally
        {
            _writes.Release();
        }
    }

    private DecoyDomainMode Mode(
        IDecoyPersonaSource persona,
        string placementKey
    )
    {
        DecoyOptions options = _options.Value;
        DecoyDomainMode mode = persona.ModeFor(placementKey)
            ?? options.DomainMode;
        if (!Enum.IsDefined(mode))
        {
            throw new InvalidOperationException(
                "IDecoyPersonaSource.ModeFor returned an unknown domain mode."
            );
        }
        if (mode == DecoyDomainMode.TenantDomain && !options.AllNodesConfirmed)
        {
            throw new InvalidOperationException(
                DetectionErrors.NodesNotConfirmed
            );
        }
        return mode;
    }

    private DecoyEntry Plan(
        string placementKey,
        DecoyDomainMode mode,
        DateTimeOffset now,
        IDecoyPersonaSource persona,
        IDecoyAccountWriter writer,
        HashSet<string> taken
    )
    {
        DecoyOptions options = _options.Value;
        for (int attempt = 0; attempt < DrawAttempts; attempt++)
        {
            var id = Guid.NewGuid();
            byte[] seed = Seed(placementKey, AccountSeed, id);
            try
            {
                DateTimeOffset at =
                    now
                    + options.RefreshInterval
                    + TimeSpan.FromTicks(
                        (long)(
                            RandomNumberGenerator.GetInt32(int.MaxValue)
                            / (double)int.MaxValue
                            * options.ProvisionSpread.Ticks
                        )
                    );
                string userId = writer.FormatUserId(seed, at);
                DecoyPersona person = persona.Create(seed, placementKey);
                string domain = DecoyOptionsValidation.Domain(
                    persona.Domain(seed, placementKey, mode)
                )
                    ?? throw new InvalidOperationException(
                        DetectionErrors.DomainRefused
                    );
                if (
                    mode == DecoyDomainMode.TenantDomain
                    && (
                        DecoyOptionsValidation.PublicMailDomains.Contains(
                            domain
                        ) || persona.IsPublicMailDomain(domain)
                    )
                )
                {
                    throw new InvalidOperationException(
                        DetectionErrors.DomainRefused
                    );
                }
                string? login = PasswordCredentialService.Login(
                    person.LoginLocalPart + "@" + domain
                );
                if (
                    login is null
                    || string.IsNullOrWhiteSpace(userId)
                    || _catalog.TryFindLogin(login, out _)
                    || _catalog.TryFindAccount(Subject(userId), out _)
                    || !taken.Add(login)
                    || !taken.Add("\0" + userId)
                )
                {
                    continue;
                }
                return new DecoyEntry(
                    id,
                    DecoyKind.Account,
                    placementKey,
                    DecoyGeneration.Planned,
                    at
                )
                {
                    UserId = userId,
                    Login = login,
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
        throw new InvalidOperationException(
            "The decoy values kept colliding with existing decoys; check IDecoyPersonaSource and IDecoyAccountWriter.FormatUserId."
        );
    }

    // The optional product row of a planted credential, shaped as
    // CredentialService.IssueAsync would store it: a personal token owned
    // by a created decoy account of the placement when one exists, a
    // machine secret by a workload whose id comes from FormatUserId, a
    // plausible name, owner version 0, and the hash of another random
    // secret. The writer sets Audience and Scopes (and may set the owner's
    // current version) before storing it.
    private CredentialRecord CredentialRow(
        DecoyEntry entry,
        IDecoyAccountWriter writer,
        DateTimeOffset now
    )
    {
        string authority = _authentication.Value.Authority;
        string prefix = entry.PlantedSecret![..5];
        CredentialKind kind =
            prefix == "fpat_"
                ? CredentialKind.PersonalAccessToken
                : CredentialKind.MachineClientSecret;
        CredentialOwner? owner = null;
        if (kind == CredentialKind.PersonalAccessToken)
        {
            owner = _catalog
                .Snapshot.EntriesOf(entry.PlacementKey)
                .Where(account =>
                    account.Kind == DecoyKind.Account
                    && account.Generation == DecoyGeneration.Created
                    && account.UserId is not null
                )
                .Select(account => new CredentialOwner(
                    CredentialOwnerKind.User,
                    authority,
                    account.UserId!
                ))
                .FirstOrDefault();
        }
        if (owner is null)
        {
            byte[] seed = Seed(entry.PlacementKey, CredentialSeed, entry.Id);
            try
            {
                owner = new CredentialOwner(
                    kind == CredentialKind.PersonalAccessToken
                        ? CredentialOwnerKind.User
                        : CredentialOwnerKind.Workload,
                    authority,
                    writer.FormatUserId(seed, now)
                );
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
        int days = CredentialDays[
            RandomNumberGenerator.GetInt32(CredentialDays.Length)
        ];
        var lifetime = TimeSpan.FromDays(days);
        TimeSpan maximum = _credentials.Value.MaximumLifetime;
        return new CredentialRecord(
            entry.CredentialSelector!,
            kind,
            owner,
            0,
            CredentialNames[
                RandomNumberGenerator.GetInt32(CredentialNames.Length)
            ],
            "",
            [],
            new CredentialNetworkPolicy(CredentialNetworkMode.Unrestricted, []),
            AuthenticationRules.Hash(
                prefix
                    + entry.CredentialSelector
                    + "."
                    + AuthenticationRules.Token()
            ),
            now,
            now + (lifetime < maximum ? lifetime : maximum),
            null
        );
    }

    private DecoyAccountSpec Spec(DecoyEntry entry, IDecoyPersonaSource persona)
    {
        byte[] seed = Seed(entry.PlacementKey, AccountSeed, entry.Id);
        try
        {
            DecoyPersona person = persona.Create(seed, entry.PlacementKey);
            return new DecoyAccountSpec(
                Subject(entry.UserId!),
                entry.Login!,
                (person.GivenName + " " + person.FamilyName).Trim(),
                entry.PlacementKey
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    private byte[] Seed(string placementKey, string kind, Guid entryId) =>
        _values.Seed(placementKey, kind, ValueGeneration, Index(entryId));

    private AuthenticationSubject Subject(string userId) =>
        new(_authentication.Value.Authority, userId);

    // Entries of a kind in the placement: the shard being written plus any
    // other shard the snapshot holds them in.
    private int Existing(
        ImmutableArray<DecoyEntry> shard,
        string placementKey,
        DecoyKind kind
    )
    {
        var ids = new HashSet<Guid>();
        foreach (
            DecoyEntry entry in shard.Concat(
                _catalog.Snapshot.EntriesOf(placementKey)
            )
        )
        {
            if (
                entry.Kind == kind
                && string.Equals(
                    entry.PlacementKey,
                    placementKey,
                    StringComparison.Ordinal
                )
            )
            {
                ids.Add(entry.Id);
            }
        }
        return ids.Count;
    }

    // The index of the entry, in the given state when one is given.
    private static int IndexOf(
        ImmutableArray<DecoyEntry> entries,
        Guid entryId,
        int? generation
    )
    {
        for (int index = 0; index < entries.Length; index++)
        {
            if (
                entries[index].Id == entryId
                && (
                    generation is null
                    || entries[index].Generation == generation
                )
            )
            {
                return index;
            }
        }
        return -1;
    }

    private ImmutableArray<int> ShardsHolding(Guid entryId) =>
        [
            .. _catalog
                .Snapshot.Shards.Where(shard =>
                    shard.Entries.Any(entry => entry.Id == entryId)
                )
                .Select(shard => shard.ShardId),
        ];

    // Reads, checks and opens one shard row, applies change (null: nothing
    // to write) and swaps the result in; true when written.
    private async Task<bool> UpdateShardAsync(
        int shardId,
        Func<ImmutableArray<DecoyEntry>, ImmutableArray<DecoyEntry>?> change,
        CancellationToken cancellationToken
    )
    {
        for (int attempt = 0; attempt < WriteAttempts; attempt++)
        {
            RegistryShard row = await ReadShardAsync(
                shardId,
                cancellationToken
            );
            if (change(Open(row)) is not { } next)
            {
                return false;
            }
            long version = checked(row.Version + 1);
            byte[] json = RegistryPlaintext.Encode(next);
            byte[] ciphertext;
            try
            {
                ciphertext = _cipher.Encrypt(
                    shardId,
                    _cipher.CurrentKeyId,
                    version,
                    json
                );
            }
            finally
            {
                CryptographicOperations.ZeroMemory(json);
            }
            if (
                await _store.TryUpdateAsync(
                    new RegistryShard(
                        shardId,
                        _cipher.CurrentKeyId,
                        ciphertext,
                        version
                    ),
                    row.Version,
                    cancellationToken
                )
            )
            {
                await RefreshAfterWriteAsync(cancellationToken);
                return true;
            }
        }
        throw Conflict("the shard kept changing under concurrent writers");
    }

    private async Task<RegistryShard> ReadShardAsync(
        int shardId,
        CancellationToken cancellationToken
    )
    {
        ImmutableArray<RegistryShard> rows = await _store.ReadShardsAsync(
            [shardId],
            cancellationToken
        );
        RegistryShard row = rows.FirstOrDefault(row => row.ShardId == shardId)
            ?? throw Conflict("a shard row is missing");
        if (row.Version < _catalog.Snapshot.Shards[shardId].Version)
        {
            throw Conflict(
                "a shard row is older than the version this node already read"
            );
        }
        return row;
    }

    // Every entry of every shard, read fresh and checked like a write;
    // entries a rekey left in two shards appear once.
    private async Task<ImmutableArray<DecoyEntry>> ReadAllAsync(
        CancellationToken cancellationToken
    )
    {
        ImmutableArray<RegistryShard> rows = await _store.ReadShardsAsync(
            [.. Enumerable.Range(0, DecoyRegistryCipher.ShardCount)],
            cancellationToken
        );
        var entries = new Dictionary<Guid, DecoyEntry>();
        for (int id = 0; id < DecoyRegistryCipher.ShardCount; id++)
        {
            RegistryShard row = rows.FirstOrDefault(row => row.ShardId == id)
                ?? throw Conflict("a shard row is missing");
            if (row.Version < _catalog.Snapshot.Shards[id].Version)
            {
                throw Conflict(
                    "a shard row is older than the version this node already read"
                );
            }
            foreach (DecoyEntry entry in Open(row))
            {
                entries.TryAdd(entry.Id, entry);
            }
        }
        return [.. entries.Values.OrderBy(entry => entry.Id)];
    }

    // A shard under neither the current nor a retired key, or tampered,
    // refuses the write instead of being overwritten.
    private ImmutableArray<DecoyEntry> Open(RegistryShard row)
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
            throw Conflict(
                "a shard row does not open under the current or a retired key"
            );
        }
        finally
        {
            if (json is not null)
            {
                CryptographicOperations.ZeroMemory(json);
            }
        }
    }

    // The write is committed; a failed reload only delays this node's view
    // and is counted by the catalog.
    private async Task RefreshAfterWriteAsync(
        CancellationToken cancellationToken
    )
    {
        try
        {
            await _catalog.RefreshAsync(cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested) { }
    }

    private static void Placement(string placementKey)
    {
        ArgumentNullException.ThrowIfNull(placementKey);
        if (
            placementKey == DrillPlacement
            || placementKey.Length is 0 or > 128
            || placementKey.AsSpan().ContainsAnyExcept(PlacementCharacters)
        )
        {
            throw new InvalidOperationException(
                DetectionErrors.InvalidPlacement
            );
        }
    }

    private static InvalidOperationException Conflict(string reason) =>
        new(DetectionErrors.RegistryConflict + ": " + reason + ".");
}
