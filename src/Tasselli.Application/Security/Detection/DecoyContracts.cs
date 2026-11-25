using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.Detection;

/// <summary>What a decoy registry entry stands for.</summary>
public enum DecoyKind
{
    /// <summary>A decoy account with a login and a password.</summary>
    Account = 1,

    /// <summary>A planted API credential.</summary>
    Credential = 2,

    /// <summary>A decoy product record (reserved).</summary>
    Record = 3,

    /// <summary>A decoy URL (reserved).</summary>
    Url = 4,
}

/// <summary>Which domains decoy logins use.</summary>
public enum DecoyDomainMode
{
    /// <summary>A domain the tenant verified with the product; needs every node on 0.28.</summary>
    TenantDomain = 1,

    /// <summary>One of the operator's own domains (default).</summary>
    OperatorDomains = 2,
}

/// <summary>Reserved: the decoy-environment uses a placement opts into. Inert in 0.28.</summary>
[Flags]
public enum DecoyEnvironmentUse
{
    /// <summary>No decoy environment (option A).</summary>
    None = 0,

    /// <summary>Reserved: planted credentials.</summary>
    Credentials = 1,

    /// <summary>Reserved: cracked decoy passwords.</summary>
    Password = 2,

    /// <summary>Reserved: both.</summary>
    Both = Credentials | Password,
}

/// <summary>One registry entry; lives only inside the encrypted registry. ToString is redacted.</summary>
/// <param name="Id">The random entry id.</param>
/// <param name="Kind">What the entry stands for.</param>
/// <param name="PlacementKey">The placement (usually a tenant) the decoy lives in.</param>
/// <param name="Generation">
/// The entry's provisioning state: 0 planned (no product rows yet;
/// CreatedAt is the planned time), 1 created (product rows exist), 2
/// retiring (rows being deleted; CreatedAt is when retirement started), 3 a
/// planted credential without a product row. Product counts see state 1
/// only.
/// </param>
/// <param name="CreatedAt">See Generation.</param>
public sealed record DecoyEntry(
    Guid Id,
    DecoyKind Kind,
    string PlacementKey,
    int Generation,
    DateTimeOffset CreatedAt
)
{
    /// <summary>Accounts: the product user id.</summary>
    public Guid? UserId { get; init; }

    /// <summary>Accounts: the login.</summary>
    public string? Login { get; init; }

    /// <summary>Credentials: the selector.</summary>
    public string? CredentialSelector { get; init; }

    /// <summary>Credentials only: the planted secret.</summary>
    public string? PlantedSecret { get; init; }

    /// <summary>Reserved for decoy records.</summary>
    public string? RecordKey { get; init; }

    /// <summary>Where it was planted, at most 200 characters.</summary>
    public string? Label { get; init; }

    /// <summary>True for the drill's own decoys.</summary>
    public bool Drill { get; init; }

    /// <summary>Reserved; None in 0.28.</summary>
    public DecoyEnvironmentUse Environment { get; init; }

    /// <summary>Reserved; false in 0.28.</summary>
    public bool EnvironmentRetired { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[decoy entry]";
}

/// <summary>
/// The in-memory decoy catalog. Register it as a singleton. Lookups never
/// perform I/O and allocate nothing on a miss. A lookup that throws is
/// counted and treated as no decoy by the login paths.
/// </summary>
public interface IDecoyCatalog
{
    /// <summary>True when the subject is a decoy account.</summary>
    bool IsDecoySubject(AuthenticationSubject subject);

    /// <summary>Finds the registry entry of a decoy account.</summary>
    bool TryFindAccount(AuthenticationSubject subject, out Guid entryId);

    /// <summary>True when the login belongs to a decoy account; same matching as TryFindLogin.</summary>
    bool IsDecoyLogin(string login);

    /// <summary>
    /// Finds the registry entry of a decoy login. login arrives exactly as
    /// the calling path normalized it (trimmed); the catalog does no further
    /// normalization and compares ordinally.
    /// </summary>
    bool TryFindLogin(string login, out Guid entryId);

    /// <summary>True when the account key (AuthenticationRules.SubjectKey) is a decoy's.</summary>
    bool IsDecoyAccountKey(string accountKey);

    /// <summary>The planted credential with this selector, or null.</summary>
    DecoyEntry? FindCredential(string selector);

    /// <summary>The decoys of one placement, for product queries to exclude.</summary>
    DecoyExclusions GetExclusions(string placementKey);

    /// <summary>Every decoy; throws Detection.ExclusionTooLarge above DecoyOptions.MaxGlobalExclusion.</summary>
    DecoyExclusions GetAllExclusions();

    /// <summary>For platform-wide counts.</summary>
    int Count(DecoyKind kind, Func<string, bool>? placementFilter = null);

    /// <summary>Reloads changed registry shards.</summary>
    Task RefreshAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Fail-closed lookup for erasure: reloads changed shards on this node
    /// first and answers Unavailable when the first load has not finished,
    /// the reload throws or any shard fails to load. Never answers NotDecoy
    /// on a doubt.
    /// </summary>
    Task<DecoyLookup> FindAccountFreshAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    );

    /// <summary>FindAccountFreshAsync by account key (AuthenticationRules.SubjectKey); the entry id is not reported.</summary>
    Task<DecoyLookup> FindAccountKeyFreshAsync(
        string accountKey,
        CancellationToken cancellationToken
    );
}

/// <summary>What a fail-closed decoy lookup found.</summary>
public enum DecoyLookupResult
{
    /// <summary>The subject is not a decoy.</summary>
    NotDecoy = 1,

    /// <summary>The subject is a decoy account.</summary>
    Decoy = 2,

    /// <summary>The catalog could not confirm either answer.</summary>
    Unavailable = 3,
}

/// <summary>A fail-closed decoy lookup; EntryId is set for a Decoy found by subject. ToString is redacted.</summary>
public sealed record DecoyLookup(DecoyLookupResult Result, Guid? EntryId = null)
{
    /// <summary>Not a decoy.</summary>
    public static readonly DecoyLookup NotDecoy = new(
        DecoyLookupResult.NotDecoy
    );

    /// <summary>Could not be confirmed.</summary>
    public static readonly DecoyLookup Unavailable = new(
        DecoyLookupResult.Unavailable
    );

    /// <summary>Redacted.</summary>
    public override string ToString() => "[decoy lookup]";
}

/// <summary>Values product queries exclude so decoys never show; UserIds are lowercase "D" text. ToString is redacted.</summary>
public sealed record DecoyExclusions(
    ImmutableArray<string> UserIds,
    ImmutableArray<string> Logins,
    ImmutableArray<string> CredentialSelectors,
    ImmutableArray<string> RecordKeys
)
{
    // Keyed by the UserIds array, so a with-copy holding other ids never
    // shares a cache and equality stays over the four lists.
    private static readonly ConditionalWeakTable<
        string[],
        ConcurrentDictionary<Type, object>
    > Parsed = [];

    /// <summary>
    /// UserIds parsed to the product key type, once per UserIds list and key
    /// type: the first parse of a TKey is the one cached.
    /// </summary>
    public ImmutableArray<TKey> UserIdsAs<TKey>(Func<string, TKey> parse)
    {
        ArgumentNullException.ThrowIfNull(parse);
        string[]? ids = ImmutableCollectionsMarshal.AsArray(UserIds);
        if (ids is null || ids.Length == 0)
        {
            return [];
        }
        return (ImmutableArray<TKey>)
            Parsed
                .GetOrCreateValue(ids)
                .GetOrAdd(
                    typeof(TKey),
                    static (_, state) => Parse(state),
                    (ids, parse)
                );

        static object Parse((string[] Ids, Func<string, TKey> Parse) state)
        {
            ImmutableArray<TKey> values = [.. state.Ids.Select(state.Parse)];
            return values;
        }
    }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[decoy exclusions]";
}

/// <summary>
/// Product port: creates and deletes the product-side rows of a decoy.
/// Obligations: no invitation, welcome or other product mail; no
/// directory-sync or domain-claim ownership of the row; actor key
/// DecoyOptions.ProvisioningActorKey; when the product audits its user
/// entity, create and delete under the same IAuditScope actor and
/// AuditReason it uses for real system-created accounts. The placement
/// "drill" belongs to the security drill: treat it as a throwaway placement
/// that is not a real tenant. The decoy's user id comes from the
/// IUserIdGenerator the product registers for its own users.
/// </summary>
public interface IDecoyAccountWriter
{
    /// <summary>Creates the product rows of a decoy account.</summary>
    Task CreateAsync(
        DecoyAccountSpec spec,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Deletes the product rows of a decoy account. It may be called again
    /// for rows already deleted, when a retirement overlaps the creation;
    /// treat a missing row as deleted.
    /// </summary>
    Task DeleteAsync(
        DecoyAccountSpec spec,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Optional product row of a planted credential, shaped as
    /// CredentialService stores an issued one: kind, owner, a plausible
    /// Name, the expiry, an unrestricted network policy and the hash of a
    /// secret that is not the planted one. Before storing it the writer sets
    /// Audience and Scopes (1 to 64) to values the product issues, and must
    /// set OwnerVersion (0 here) to the owner's current version, the value
    /// ICredentialAuthority.AuthorizeCreationAsync returns for it. A
    /// workload owner's SubjectId is the lowercase "D" text of an id from the
    /// registered IUserIdGenerator.
    /// </summary>
    Task CreateCredentialAsync(
        CredentialRecord record,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    /// <summary>
    /// Deletes the optional product row of a planted credential; a missing
    /// row counts as deleted.
    /// </summary>
    Task DeleteCredentialAsync(
        string selector,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;
}

/// <summary>The product-side shape of one decoy account. ToString is redacted.</summary>
public sealed record DecoyAccountSpec(
    AuthenticationSubject Subject,
    string Login,
    string DisplayName,
    string PlacementKey
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[decoy account spec]";
}

/// <summary>
/// Product port: plausible names and the login domain for a placement. The
/// placement "drill" belongs to the security drill: treat it as a throwaway
/// placement that is not a real tenant.
/// </summary>
public interface IDecoyPersonaSource
{
    /// <summary>A plausible person, derived from the seed.</summary>
    DecoyPersona Create(ReadOnlySpan<byte> seed, string placementKey);

    /// <summary>
    /// OperatorDomains: one of the operator's domains. TenantDomain: only a
    /// domain the tenant verified with the product, never a public mail
    /// provider.
    /// </summary>
    string Domain(
        ReadOnlySpan<byte> seed,
        string placementKey,
        DecoyDomainMode mode
    );

    /// <summary>True for a public mail provider domain; added to the packaged list.</summary>
    bool IsPublicMailDomain(string domain) => false;

    /// <summary>
    /// Per placement (usually per tenant) override of DecoyOptions.DomainMode;
    /// null keeps the host default.
    /// </summary>
    DecoyDomainMode? ModeFor(string placementKey) => null;

    /// <summary>Reserved: decoy-environment uses of a placement. None in 0.28.</summary>
    DecoyEnvironmentUse EnvironmentFor(string placementKey) =>
        DecoyEnvironmentUse.None;
}

/// <summary>A plausible person for a decoy account. ToString is redacted.</summary>
public sealed record DecoyPersona(
    string GivenName,
    string FamilyName,
    string LoginLocalPart
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[decoy persona]";
}

/// <summary>Provisions, retires and exports decoys.</summary>
public interface IDecoyProvisioner
{
    /// <summary>Schedules missing decoys over ProvisionSpread; returns the planned entries.</summary>
    Task<ImmutableArray<DecoyEntry>> EnsureAccountsAsync(
        string placementKey,
        int count,
        CancellationToken cancellationToken
    );

    /// <summary>Plants a credential; the secret is returned here and on redisplay only.</summary>
    Task<PlantedCredential> IssueCredentialAsync(
        string placementKey,
        CredentialKind kind,
        string label,
        CancellationToken cancellationToken
    );

    /// <summary>Returns the planted secret of an existing credential entry again.</summary>
    Task<PlantedCredential> RedisplayCredentialAsync(
        Guid entryId,
        CancellationToken cancellationToken
    );

    /// <summary>Revokes the decoy's intents, deletes its rows, then its entry.</summary>
    Task RetireAsync(Guid entryId, CancellationToken cancellationToken);

    /// <summary>
    /// Re-encrypts every shard under DecoyOptions.Key. Call it only after every
    /// node has run the new configuration for one RefreshInterval, with
    /// provisioning and retirement paused until it completes.
    /// </summary>
    Task RekeyAsync(CancellationToken cancellationToken);

    /// <summary>Encrypted to DecoyOptions.EscrowRecipients (P-256 public keys), never to the decoy key.</summary>
    Task ExportRegistryAsync(
        Stream output,
        CancellationToken cancellationToken
    );
}

/// <summary>A planted credential's secret. ToString is redacted.</summary>
public sealed record PlantedCredential(Guid EntryId, string Secret)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[planted credential]";
}
