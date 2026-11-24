using System.Buffers;
using System.Buffers.Binary;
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
// (Detection.RegistryConflict). Writes of this process run one at a time;
// lookups always scan the whole snapshot, never only ShardOf.
//
// Accounts: EnsureAccountsAsync writes the missing entries at once, each
// planned at a random time within ProvisionSpread and never earlier than
// one RefreshInterval from now, so every node knows a decoy before its
// product rows exist. A planned entry carries Generation 0 and its planned
// time as CreatedAt; the provisioning job claims a due entry with a CAS
// that sets Generation 1 and CreatedAt to the real creation time (one node
// wins), then creates the product rows and the password with the
// provisioning actor key. Nothing is backdated. A decoy's values come from
// the seed of (placement, "account", 1, index), the index taken from the
// entry id, so its persona can be derived again when it is retired.
//
// Credentials: the selector and secret are drawn at random, stored only
// inside the registry entry and returned once per call. The optional
// product row stores the hash of a different random secret, so a catalog
// miss never lets the planted secret authenticate.
//
// Rekey: only after every node ran one RefreshInterval with the new key
// current and the old one retired (this process checks its own uptime).
// It copies each entry into the shard of the new key before it removes the
// old copy, so no refresh ever misses a decoy, then refreshes and refuses
// unless every shard is under the current key; only then may the old key
// be dropped.
internal sealed class DecoyProvisioner : IDecoyProvisioner, IDisposable
{
    public const int PlannedGeneration = 0;
    public const int CreatedGeneration = 1;

    private const int ValueGeneration = 1;
    private const string AccountSeed = "account";
    private const string CredentialSeed = "credential";
    private const int WriteAttempts = 8;
    private const int DrawAttempts = 8;
    private const int PasswordAttempts = 5;
    private const int MaximumLabelLength = 200;

    private static readonly TimeSpan OrphanGrace = TimeSpan.FromHours(1);

    private static readonly SearchValues<char> PlacementCharacters =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789._-");

    private static readonly ImmutableArray<int> CredentialDays =
    [
        30,
        90,
        180,
        365,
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
        await _catalog.RefreshAsync(cancellationToken);
        await RetireOrphansAsync(placementKey, scope, cancellationToken);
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
        var entry = new DecoyEntry(
            Guid.NewGuid(),
            DecoyKind.Credential,
            placementKey,
            CreatedGeneration,
            now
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
        if (options.CreateCredentialRow)
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            IDecoyAccountWriter writer =
                scope.ServiceProvider.GetRequiredService<IDecoyAccountWriter>();
            try
            {
                await writer.CreateCredentialAsync(
                    CredentialRow(entry, kind, writer, now),
                    cancellationToken
                );
            }
            catch (Exception)
            {
                await RemoveAsync(entry.Id, CancellationToken.None);
                throw;
            }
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

    // One pass of the provisioning job: claims every due planned account
    // and creates its product rows. A decoy that fails is retired.
    public async Task RunDueAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _clock.GetUtcNow();
        foreach (
            DecoyEntry entry in _catalog.Snapshot.Entries.Where(entry =>
                entry.Kind == DecoyKind.Account
                && entry.Generation == PlannedGeneration
                && entry.CreatedAt <= now
            )
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                await CreateAsync(entry, cancellationToken);
            }
            catch (Exception exception)
                when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "A decoy account could not be provisioned ({Failure}).",
                    exception.GetType().Name
                );
            }
        }
    }

    public void Dispose()
    {
        _writes.Dispose();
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

    private async Task CreateAsync(
        DecoyEntry planned,
        CancellationToken cancellationToken
    )
    {
        DecoyEntry? claimed = null;
        await _writes.WaitAsync(cancellationToken);
        try
        {
            ImmutableArray<int> shards = ShardsHolding(planned.Id);
            if (shards.IsEmpty)
            {
                return;
            }
            // The CAS of the first copy decides, never a value a lost
            // attempt computed; a copy a rekey left in another shard then
            // takes the same claim.
            DateTimeOffset now = _clock.GetUtcNow();
            DecoyEntry? candidate = null;
            bool won = await UpdateShardAsync(
                shards[0],
                entries =>
                {
                    candidate = null;
                    int index = PlannedIndex(entries, planned.Id);
                    if (index < 0)
                    {
                        return null;
                    }
                    candidate = entries[index] with
                    {
                        Generation = CreatedGeneration,
                        CreatedAt = now,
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
                        PlannedIndex(entries, planned.Id) is var index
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
        try
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            IServiceProvider services = scope.ServiceProvider;
            await services
                .GetRequiredService<IDecoyAccountWriter>()
                .CreateAsync(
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
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            await RetireAsync(claimed, CancellationToken.None);
            throw;
        }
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

    // Revokes the decoy's intents, deletes its product rows, then removes
    // its entry from every shard that holds it.
    private async Task RetireAsync(
        DecoyEntry entry,
        CancellationToken cancellationToken
    )
    {
        // A planned account has no product rows: it is removed only while
        // every copy is still planned. When another node claimed it in the
        // meantime, its rows are deleted like any created decoy's.
        if (entry is { Kind: DecoyKind.Account, Generation: PlannedGeneration })
        {
            if (await RemovePlannedAsync(entry.Id, cancellationToken))
            {
                return;
            }
            await RefreshAfterWriteAsync(cancellationToken);
            if (_catalog.Snapshot.Find(entry.Id) is not { } claimed)
            {
                return;
            }
            entry = claimed;
        }
        await using (AsyncServiceScope scope = _scopes.CreateAsyncScope())
        {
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
                    Spec(
                        entry,
                        services.GetRequiredService<IDecoyPersonaSource>()
                    ),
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
        await RemoveAsync(entry.Id, cancellationToken);
    }

    // False when a copy was already claimed; nothing is removed then.
    private async Task<bool> RemovePlannedAsync(
        Guid entryId,
        CancellationToken cancellationToken
    )
    {
        await _writes.WaitAsync(cancellationToken);
        try
        {
            bool claimed = false;
            foreach (int shardId in ShardsHolding(entryId))
            {
                await UpdateShardAsync(
                    shardId,
                    entries =>
                    {
                        claimed |= entries.Any(entry =>
                            entry.Id == entryId
                            && entry.Generation != PlannedGeneration
                        );
                        return
                            claimed
                            || !entries.Any(entry => entry.Id == entryId)
                            ? null
                            : entries.RemoveAll(entry => entry.Id == entryId);
                    },
                    cancellationToken
                );
                if (claimed)
                {
                    return false;
                }
            }
            return true;
        }
        finally
        {
            _writes.Release();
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

    // Created accounts that still have no password an hour after their
    // creation time: a node stopped between the claim and the password.
    private async Task RetireOrphansAsync(
        string placementKey,
        AsyncServiceScope scope,
        CancellationToken cancellationToken
    )
    {
        DateTimeOffset limit = _clock.GetUtcNow() - OrphanGrace;
        DecoyEntry[] candidates =
        [
            .. _catalog
                .Snapshot.EntriesOf(placementKey)
                .Where(entry =>
                    entry.Kind == DecoyKind.Account
                    && entry.Generation != PlannedGeneration
                    && entry.CreatedAt < limit
                    && entry.UserId is not null
                ),
        ];
        if (candidates.Length == 0)
        {
            return;
        }
        PasswordCredentialService passwords =
            scope.ServiceProvider.GetRequiredService<PasswordCredentialService>();
        foreach (DecoyEntry entry in candidates)
        {
            if (
                !await passwords.HasPasswordAsync(
                    Subject(entry.UserId!),
                    cancellationToken
                )
            )
            {
                await RetireAsync(entry, cancellationToken);
            }
        }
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
                    PlannedGeneration,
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

    // The optional product row of a planted credential, owned by a created
    // decoy account of the placement when a personal token has one, and
    // sealed with the hash of another random secret. The writer gives Name,
    // Audience and Scopes product-plausible values before storing it.
    private CredentialRecord CredentialRow(
        DecoyEntry entry,
        CredentialKind kind,
        IDecoyAccountWriter writer,
        DateTimeOffset now
    )
    {
        string authority = _authentication.Value.Authority;
        CredentialOwner? owner = null;
        if (kind == CredentialKind.PersonalAccessToken)
        {
            owner = _catalog
                .Snapshot.EntriesOf(entry.PlacementKey)
                .Where(account =>
                    account.Kind == DecoyKind.Account
                    && account.Generation != PlannedGeneration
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
        string prefix = entry.PlantedSecret![..5];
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
            "",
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

    private static int PlannedIndex(
        ImmutableArray<DecoyEntry> entries,
        Guid entryId
    )
    {
        for (int index = 0; index < entries.Length; index++)
        {
            if (
                entries[index].Id == entryId
                && entries[index].Generation == PlannedGeneration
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
            placementKey.Length is 0 or > 128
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
