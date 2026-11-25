using System.Collections.Frozen;
using System.Collections.Immutable;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection.Crypto;

namespace Tasselli.Detection.Registry;

// The decoy registry as one node last read it. Immutable: a refresh builds a
// new instance and the catalog swaps the reference. Every lookup reads the
// whole snapshot, never only ShardOf, because a rekey moves placements
// between shards and an entry can sit in a shard of the old key until
// RekeyAsync finished. Logins are trimmed with the login paths' own
// normalizer when the snapshot is built; lookups compare ordinally and
// allocate nothing on a miss. Never logged.
internal sealed class DecoySnapshot
{
    public static readonly DecoySnapshot Empty = Build(
        [
            .. Enumerable
                .Range(0, DecoyRegistryCipher.ShardCount)
                .Select(Shard.Unread),
        ],
        [],
        1,
        0,
        0
    );

    private static readonly DecoyExclusions None = new([], [], [], []);

    private readonly ImmutableArray<string> _authorities;
    private readonly FrozenDictionary<Guid, Guid> _userIds;
    private readonly FrozenDictionary<string, Guid> _logins;
    private readonly FrozenDictionary<string, DecoyEntry> _accountKeys;
    private readonly FrozenDictionary<string, DecoyEntry> _credentials;
    private readonly FrozenDictionary<Guid, DecoyEntry> _entries;
    private readonly FrozenDictionary<string, Placement> _placements;
    private readonly DecoyExclusions _all;
    private readonly int _allParameters;
    private readonly int _maxGlobalExclusion;

    // Increases with every snapshot a catalog publishes.
    public long Generation { get; }

    // The 64 shards in ShardId order, as read: key id, version and entries.
    public ImmutableArray<Shard> Shards { get; }

    // Every entry once, ordered by Id.
    public ImmutableArray<DecoyEntry> Entries { get; }

    // Every decoy account key (one per configured authority and account),
    // ordinal order; the sweep reads authentication_audit by these.
    public ImmutableArray<string> AccountKeys { get; }

    private DecoySnapshot(
        ImmutableArray<Shard> shards,
        ImmutableArray<string> authorities,
        int maxPerPlacement,
        int maxGlobalExclusion,
        long generation
    )
    {
        Shards = shards;
        Generation = generation;
        _authorities = authorities;
        _maxGlobalExclusion = maxGlobalExclusion;

        // Mid rekey the same entry can be read from two shards; the first
        // copy wins, so a duplicate never fails the build.
        var entries = new Dictionary<Guid, DecoyEntry>();
        foreach (Shard shard in shards)
        {
            foreach (DecoyEntry entry in shard.Entries)
            {
                entries.TryAdd(entry.Id, entry);
            }
        }
        DecoyEntry[] ordered = [.. entries.Values.OrderBy(entry => entry.Id)];
        Entries = [.. ordered];

        var userIds = new Dictionary<Guid, Guid>();
        var logins = new Dictionary<string, Guid>(StringComparer.Ordinal);
        var accountKeys = new Dictionary<string, DecoyEntry>(
            StringComparer.Ordinal
        );
        var credentials = new Dictionary<string, DecoyEntry>(
            StringComparer.Ordinal
        );
        foreach (DecoyEntry entry in ordered)
        {
            if (entry.Kind == DecoyKind.Account && entry.UserId is { } userId)
            {
                userIds.TryAdd(userId, entry.Id);
                foreach (string authority in authorities)
                {
                    if (AccountKey(authority, userId) is { } key)
                    {
                        accountKeys.TryAdd(key, entry);
                    }
                }
            }
            if (
                entry.Kind == DecoyKind.Account
                && PasswordCredentialService.Login(entry.Login) is { } login
            )
            {
                logins.TryAdd(login, entry.Id);
            }
            if (
                entry.Kind == DecoyKind.Credential
                && entry.CredentialSelector is { } selector
            )
            {
                credentials.TryAdd(selector, entry);
            }
        }
        _userIds = userIds.ToFrozenDictionary();
        _logins = logins.ToFrozenDictionary(StringComparer.Ordinal);
        _accountKeys = accountKeys.ToFrozenDictionary(StringComparer.Ordinal);
        AccountKeys = [.. accountKeys.Keys.Order(StringComparer.Ordinal)];
        _credentials = credentials.ToFrozenDictionary(StringComparer.Ordinal);
        _entries = entries.ToFrozenDictionary();
        _placements = ordered
            .GroupBy(entry => entry.PlacementKey, StringComparer.Ordinal)
            .ToFrozenDictionary(
                group => group.Key,
                group => new Placement(
                    [.. group],
                    Exclusions(group, maxPerPlacement)
                ),
                StringComparer.Ordinal
            );
        _all = Exclusions(ordered, int.MaxValue);
        _allParameters =
            PaddedParameters(_all.UserIds.Length)
            + PaddedParameters(_all.Logins.Length)
            + PaddedParameters(_all.CredentialSelectors.Length)
            + PaddedParameters(_all.RecordKeys.Length);
    }

    // authorities: the configured authorities a decoy subject may carry
    // (empty and duplicate values are dropped).
    public static DecoySnapshot Build(
        ImmutableArray<Shard> shards,
        IEnumerable<string?> authorities,
        int maxPerPlacement,
        int maxGlobalExclusion,
        long generation
    )
    {
        if (shards.Length != DecoyRegistryCipher.ShardCount)
        {
            throw new ArgumentException(
                "A snapshot holds every shard.",
                nameof(shards)
            );
        }
        return new(
            shards,
            [
                .. (authorities ?? [])
                    .OfType<string>()
                    .Where(value => value.Length > 0)
                    .Distinct(StringComparer.Ordinal),
            ],
            maxPerPlacement,
            maxGlobalExclusion,
            generation
        );
    }

    // Both lookups always run, so a match costs what a miss costs.
    public bool TryFindAccount(AuthenticationSubject? subject, out Guid entryId)
    {
        if (subject?.UserId is not { } userId || subject.Authority is null)
        {
            entryId = Guid.Empty;
            return false;
        }
        bool authority = false;
        foreach (string configured in _authorities)
        {
            authority |= string.Equals(
                subject.Authority,
                configured,
                StringComparison.Ordinal
            );
        }
        bool found = _userIds.TryGetValue(userId, out entryId);
        if (found && authority)
        {
            return true;
        }
        entryId = Guid.Empty;
        return false;
    }

    public bool TryFindLogin(string? login, out Guid entryId)
    {
        if (login is not null && _logins.TryGetValue(login, out entryId))
        {
            return true;
        }
        entryId = Guid.Empty;
        return false;
    }

    public bool IsDecoyAccountKey(string? accountKey) =>
        accountKey is not null && _accountKeys.ContainsKey(accountKey);

    // The decoy account behind an account key, or null.
    public DecoyEntry? FindAccountKey(string? accountKey) =>
        accountKey is not null
        && _accountKeys.TryGetValue(accountKey, out DecoyEntry? entry)
            ? entry
            : null;

    public DecoyEntry? FindCredential(string? selector) =>
        selector is not null
        && _credentials.TryGetValue(selector, out DecoyEntry? entry)
            ? entry
            : null;

    // Any entry by id, from whichever shard holds it.
    public DecoyEntry? Find(Guid entryId) =>
        _entries.GetValueOrDefault(entryId);

    // Every entry of a placement, from whichever shards hold them.
    public ImmutableArray<DecoyEntry> EntriesOf(string placementKey) =>
        placementKey is not null
        && _placements.TryGetValue(placementKey, out Placement? placement)
            ? placement.Entries
            : [];

    // The same instance for every call on this snapshot, so
    // DecoyExclusions.UserIdsAs parses once per snapshot.
    public DecoyExclusions GetExclusions(string placementKey) =>
        placementKey is not null
        && _placements.TryGetValue(placementKey, out Placement? placement)
            ? placement.Exclusions
            : None;

    public DecoyExclusions GetAllExclusions() =>
        _allParameters > _maxGlobalExclusion
            ? throw new InvalidOperationException(
                DetectionErrors.ExclusionTooLarge
            )
            : _all;

    // Only decoys whose product rows exist (DecoyGeneration.Created): a
    // planned, retiring or detached entry has no row a product count sees.
    public int Count(DecoyKind kind, Func<string, bool>? placementFilter)
    {
        int count = 0;
        foreach ((string key, Placement placement) in _placements)
        {
            if (placementFilter is null || placementFilter(key))
            {
                foreach (DecoyEntry entry in placement.Entries)
                {
                    if (
                        entry.Kind == kind
                        && entry.Generation == DecoyGeneration.Created
                    )
                    {
                        count++;
                    }
                }
            }
        }
        return count;
    }

    // True when every shard was last written under keyId; checked after a
    // rekey before the old key may be dropped.
    public bool AllShardsUnder(string keyId) =>
        Shards.All(shard =>
            string.Equals(shard.KeyId, keyId, StringComparison.Ordinal)
        );

    public override string ToString() => "[decoy snapshot]";

    // The parameters EF Core 10 emits for a list of n values: it pads the
    // list (5 and below exact, then to a multiple of 10 up to 200, of 50 up
    // to 1,000 and of 100 above), so the global budget counts each list at
    // this size (measured with ToQueryString on EF Core 10.0.15).
    public static int PaddedParameters(int n) =>
        n switch
        {
            <= 5 => n,
            <= 200 => RoundUp(n, 10),
            <= 1000 => RoundUp(n, 50),
            _ => RoundUp(n, 100),
        };

    private static int RoundUp(int n, int step) => (n + step - 1) / step * step;

    private static string? AccountKey(string authority, Guid userId)
    {
        try
        {
            return AuthenticationRules.SubjectKey(new(authority, userId));
        }
        catch (StrongAuthenticationException)
        {
            // An authority or user id no login path accepts.
            return null;
        }
    }

    private static DecoyExclusions Exclusions(
        IEnumerable<DecoyEntry> entries,
        int max
    )
    {
        DecoyEntry[] list = [.. entries];
        return new(
            Values(
                list,
                entry => entry.UserId is { } id ? id.ToString("D") : null,
                max
            ),
            Values(list, entry => entry.Login, max),
            Values(list, entry => entry.CredentialSelector, max),
            Values(list, entry => entry.RecordKey, max)
        );
    }

    private static ImmutableArray<string> Values(
        DecoyEntry[] entries,
        Func<DecoyEntry, string?> value,
        int max
    ) =>
        [
            .. entries
                .Select(value)
                .OfType<string>()
                .Distinct(StringComparer.Ordinal)
                .Take(max),
        ];

    // One shard as read. Version -1 means not read yet.
    internal sealed record Shard(
        int ShardId,
        string KeyId,
        long Version,
        ImmutableArray<DecoyEntry> Entries
    )
    {
        public static Shard Unread(int shardId) => new(shardId, "", -1, []);

        public override string ToString() => "[decoy registry shard]";
    }

    private sealed record Placement(
        ImmutableArray<DecoyEntry> Entries,
        DecoyExclusions Exclusions
    )
    {
        public override string ToString() => "[decoy placement]";
    }
}

// The state a registry entry's Generation carries. The values a decoy
// derives from its seed always use generation 1, whatever the state.
internal static class DecoyGeneration
{
    // Product rows not created yet; CreatedAt is the planned time.
    public const int Planned = 0;

    // Product rows exist; CreatedAt is their creation time.
    public const int Created = 1;

    // Retirement started; CreatedAt is when it started.
    public const int Retiring = 2;

    // A planted credential without a product row.
    public const int Detached = 3;
}
