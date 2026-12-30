using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication.EntityFrameworkCore;

// The identity stage of a subject erasure (design 3.1, 3.2, 4.5, 6). The
// challenge scan runs first, outside any transaction; then one transaction
// under the execution strategy claims the account row (a no-op update that
// tolerates a missing row, so a rerun after the account is gone finishes),
// deletes child rows first with ExecuteDelete (never a cascade, never a
// tracked delete the audit interceptor would capture) and adds the one
// Authentication.SubjectErased event through AddAuditAsync, so the access
// chain gets its rows like any event and its observers run after the
// commit. Rows are matched by the scope's account key and its exact
// authority and user id text: a legacy scope never reaches a current key.
public sealed partial class EfStrongAuthenticationStore<TContext>
    where TContext : DbContext
{
    private const int ErasurePage = 200;
    private const int ErasureChunk = 500;

    internal async Task<SubjectErasurePreflight> ErasurePreflightAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        string key = scope.AccountKey;
        IQueryable<AuthenticationAuditRecord> audit = context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking();
        int kept = await audit.CountAsync(
            row => row.AccountKey == key,
            cancellationToken
        );
        string? eventKey = kept > 0 ? key : null;
        Guid id = scope.ErasureId;
        var existing = await audit
            .Where(row => row.Id == id)
            .Select(row => new
            {
                row.EventCode,
                row.AuthorityHash,
                row.AccountKey,
                row.OccurredUtcTicks,
            })
            .FirstOrDefaultAsync(cancellationToken);
        bool conflict =
            existing is not null
            && !(
                existing.EventCode == SubjectErasureNames.EventCode
                && existing.AuthorityHash
                    == AuthenticationRules.Hash(scope.Authority)
                && existing.AccountKey == eventKey
            );
        return new(conflict, eventKey, kept)
        {
            EventAt =
                existing is null || conflict
                    ? null
                    : new DateTimeOffset(
                        existing.OccurredUtcTicks,
                        TimeSpan.Zero
                    ),
        };
    }

    internal async Task<bool> ErasureAccountExistsAsync(
        string accountKey,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Set<AuthenticationAccountRecord>()
            .AsNoTracking()
            .AnyAsync(row => row.Key == accountKey, cancellationToken);
    }

    internal async Task<SubjectErasureIdentityResult> EraseIdentityAsync(
        SubjectErasureScope scope,
        string actorKey,
        SubjectErasurePreflight preflight,
        ImmutableArray<string> limitDigests,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.ActorKey(actorKey);
        ErasureMap map;
        await using (
            TContext probe = await factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            map = new ErasureMap(probe);
        }
        long scanStart = scope.Now.UtcTicks;
        (List<string> challenges, List<string> unreadable) = map.Challenges
            ? await ScanChallengesAsync(scope, null, cancellationToken)
            : ([], []);
        IdentityCounts counts;
        try
        {
            counts = await SessionTransactionAsync(
                context =>
                    EraseIdentityRowsAsync(
                        context,
                        map,
                        scope,
                        actorKey,
                        preflight,
                        challenges,
                        scanStart,
                        limitDigests,
                        cancellationToken
                    ),
                cancellationToken
            );
        }
        catch (DbUpdateException)
        {
            // A concurrent run with the same ErasureId inserted the event
            // first; this attempt rolled back. Running again finds that
            // event and writes everything else without it.
            counts = await SessionTransactionAsync(
                context =>
                    EraseIdentityRowsAsync(
                        context,
                        map,
                        scope,
                        actorKey,
                        preflight,
                        challenges,
                        scanStart,
                        limitDigests,
                        cancellationToken
                    ),
                cancellationToken
            );
        }
        return new(
            [
                Report(
                    "interactive_session_tokens",
                    map.Sessions,
                    counts.Tokens
                ),
                Report("interactive_sessions", map.Sessions, counts.Sessions),
                Report(
                    "authentication_login_continuations",
                    map.Continuations,
                    counts.Continuations
                ),
                Report(
                    "authentication_oidc_login_intents",
                    map.OidcLoginIntents,
                    counts.OidcLoginIntents
                ),
                Report(
                    "authentication_external_login_intents",
                    map.ExternalLoginIntents,
                    counts.ExternalLoginIntents
                ),
                Report(
                    "authentication_passwords",
                    map.Passwords,
                    counts.Passwords
                ),
                Report("authentication_credentials", true, counts.Credentials),
                Report(
                    "authentication_challenges",
                    map.Challenges,
                    counts.Challenges
                ) with
                {
                    Unreadable = unreadable
                        .Union(
                            counts.UnreadableChallenges,
                            StringComparer.Ordinal
                        )
                        .Count(),
                },
                Report("one_time_intents", map.Intents, counts.Intents),
                Report(
                    "action_limits",
                    map.Limits && !limitDigests.IsDefault,
                    counts.Limits
                ),
                Report(
                    "authentication_action_confirmations",
                    map.ActionConfirmations,
                    counts.ActionConfirmations
                ),
                Report(
                    "authentication_remembered_factors",
                    map.RememberedFactors,
                    counts.RememberedFactors
                ),
                Report("authentication_network_zones", map.NetworkZones, 0) with
                {
                    Redacted = counts.BlockAuthors,
                },
                Report(
                    "authentication_access_context",
                    map.AccessContext,
                    counts.AccessContext
                ),
                Report("authentication_accounts", true, counts.Accounts),
                new SubjectErasureStoreReport(
                    SubjectErasureNames.Identity,
                    "authentication_audit",
                    SubjectErasureOutcome.Done
                )
                {
                    Kept = preflight.Kept,
                },
            ],
            counts.EventWritten
        );
    }

    // The identity binding of a legacy key (lane U contract, step 5) and
    // its tenant binding (step 6). A 0.28 account payload carries the
    // subject's user id as text, so it is read as JSON, never as an
    // AuthenticationSubject.
    internal async Task<LegacySubjectBinding> BindLegacySubjectAsync(
        string authority,
        string legacyUserId,
        string accountKey,
        string? tenantPartition,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        ErasureMap map = new(context);
        string authorityHash = AuthenticationRules.Hash(authority);
        string? payload = await context
            .Set<AuthenticationAccountRecord>()
            .AsNoTracking()
            .Where(row => row.Key == accountKey)
            .Select(row => row.ProtectedPayload)
            .FirstOrDefaultAsync(cancellationToken);
        bool proven;
        if (payload is not null)
        {
            if (
                !SubjectMatches(
                    payload,
                    "account:" + accountKey,
                    authority,
                    legacyUserId
                )
            )
            {
                return new(LegacySubjectProof.IdentityMismatch, false);
            }
            proven = true;
        }
        else
        {
            proven = await context
                .Set<AuthenticationAuditRecord>()
                .AsNoTracking()
                .AnyAsync(
                    row =>
                        row.AccountKey == accountKey
                        && row.AuthorityHash == authorityHash,
                    cancellationToken
                );
            if (!proven && map.Intents)
            {
                proven = (
                    await context
                        .Set<OneTimeIntentRecord>()
                        .AsNoTracking()
                        .Where(row =>
                            row.Authority == authority
                            && row.UserId == legacyUserId
                        )
                        .Select(row => new { row.Authority, row.UserId })
                        .ToArrayAsync(cancellationToken)
                ).Any(row =>
                    string.Equals(
                        row.Authority,
                        authority,
                        StringComparison.Ordinal
                    )
                    && string.Equals(
                        row.UserId,
                        legacyUserId,
                        StringComparison.Ordinal
                    )
                );
            }
        }
        string[] chains = AccessChainMapped(context)
            ? await (
                from audit in context.Set<AuthenticationAuditRecord>()
                join chain in context.Set<AuthenticationAuditChainRecord>()
                    on audit.Id equals chain.AuditId
                where audit.AccountKey == accountKey
                select chain.ChainId
            )
                .Distinct()
                .ToArrayAsync(cancellationToken)
            : [];
        string? expected = tenantPartition is null
            ? null
            : AuditChains.ChainId(AuditStream.Access, tenantPartition);
        if (
            chains.Any(chain =>
                !string.Equals(chain, expected, StringComparison.Ordinal)
            )
        )
        {
            return new(LegacySubjectProof.TenantMismatch, false);
        }
        bool verified = chains.Length > 0;
        if (_partitions is not null)
        {
            string resolved = await _partitions.ResolveAsync(
                new AuditPartitionRequest(AuditStream.Access, accountKey),
                cancellationToken
            );
            if (
                !string.Equals(
                    resolved,
                    tenantPartition,
                    StringComparison.Ordinal
                )
            )
            {
                return new(LegacySubjectProof.TenantMismatch, false);
            }
            verified = true;
        }
        return new(
            proven
                ? LegacySubjectProof.Proven
                : LegacySubjectProof.NothingFound,
            verified
        );
    }

    private async Task<IdentityCounts> EraseIdentityRowsAsync(
        TContext context,
        ErasureMap map,
        SubjectErasureScope scope,
        string actorKey,
        SubjectErasurePreflight preflight,
        List<string> challenges,
        long scanStart,
        ImmutableArray<string> limitDigests,
        CancellationToken cancellationToken
    )
    {
        string key = scope.AccountKey;
        var counts = new IdentityCounts();
        if (!scope.Probe)
        {
            // The erasure's own claim: the no-op update other writers of the
            // account take, without the requirement that the row exists.
            await context
                .Set<AuthenticationAccountRecord>()
                .Where(row => row.Key == key)
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.Version,
                            row => row.Version
                        ),
                    cancellationToken
                );
        }
        if (map.Sessions)
        {
            Guid[] sessions = await context
                .Set<InteractiveSessionRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.AccountKey == key || row.ActorAccountKey == key
                )
                .Select(row => row.Id)
                .ToArrayAsync(cancellationToken);
            if (!scope.Probe)
            {
                foreach (Guid[] chunk in sessions.Chunk(ErasureChunk))
                {
                    counts.Tokens += await context
                        .Set<InteractiveSessionTokenRecord>()
                        .Where(row => chunk.Contains(row.SessionId))
                        .ExecuteDeleteAsync(cancellationToken);
                    counts.Sessions += await context
                        .Set<InteractiveSessionRecord>()
                        .Where(row => chunk.Contains(row.Id))
                        .ExecuteDeleteAsync(cancellationToken);
                }
            }
        }
        if (map.Continuations && !scope.Probe)
        {
            counts.Continuations = await context
                .Set<LoginContinuationRecord>()
                .Where(row => row.AccountKey == key)
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (map.OidcLoginIntents && !scope.Probe)
        {
            counts.OidcLoginIntents = await context
                .Set<OidcLoginIntentRecord>()
                .Where(row => row.AccountKey == key)
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (map.ExternalLoginIntents && !scope.Probe)
        {
            counts.ExternalLoginIntents = await context
                .Set<ExternalLoginIntentRecord>()
                .Where(row => row.AccountKey == key)
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (map.Passwords && !scope.Probe)
        {
            counts.Passwords = await context
                .Set<AuthenticationPasswordRecord>()
                .Where(row => row.AccountKey == key)
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (!scope.Probe)
        {
            counts.Credentials = await context
                .Set<AuthenticationCredentialRecord>()
                .Where(row => row.AccountKey == key)
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (map.Challenges)
        {
            // Challenges created since the scan expire after it started.
            (List<string> recent, List<string> unreadable) =
                await ScanChallengesAsync(
                    scope,
                    (context, scanStart),
                    cancellationToken
                );
            counts.UnreadableChallenges = unreadable;
            string[] matched =
            [
                .. challenges.Union(recent, StringComparer.Ordinal),
            ];
            if (!scope.Probe)
            {
                foreach (string[] chunk in matched.Chunk(ErasureChunk))
                {
                    counts.Challenges += await context
                        .Set<AuthenticationChallengeRecord>()
                        .Where(row => chunk.Contains(row.Key))
                        .ExecuteDeleteAsync(cancellationToken);
                }
            }
        }
        if (map.Intents)
        {
            string authority = scope.Authority;
            string userId = scope.UserIdText;
            // Filtered again in memory, so a case-insensitive collation
            // never widens the match.
            Guid[] intents = [.. (
                    await context
                        .Set<OneTimeIntentRecord>()
                        .AsNoTracking()
                        .Where(row =>
                            row.Authority == authority && row.UserId == userId
                        )
                        .Select(row => new
                        {
                            row.Id,
                            row.Authority,
                            row.UserId,
                        })
                        .ToArrayAsync(cancellationToken)
                ).Where(row => string.Equals(row.Authority, authority, StringComparison.Ordinal) && string.Equals(row.UserId, userId, StringComparison.Ordinal)).Select(row => row.Id)];
            if (!scope.Probe)
            {
                foreach (Guid[] chunk in intents.Chunk(ErasureChunk))
                {
                    counts.Intents += await context
                        .Set<OneTimeIntentRecord>()
                        .Where(row => chunk.Contains(row.Id))
                        .ExecuteDeleteAsync(cancellationToken);
                }
            }
        }
        if (map.Limits && !limitDigests.IsDefaultOrEmpty && !scope.Probe)
        {
            string[] digests = [.. limitDigests];
            counts.Limits = await context
                .Set<ActionLimitRecord>()
                .Where(row => digests.Contains(row.KeyHash))
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (map.ActionConfirmations && !scope.Probe)
        {
            // Audit and audit detail rows of the confirmations are kept: they
            // hold codes and digests only, and are part of the chain hash.
            counts.ActionConfirmations = await context
                .Set<ActionConfirmationRecord>()
                .Where(row => row.AccountKey == key)
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (map.RememberedFactors && !scope.Probe)
        {
            // The audit rows of the grants are kept: they hold codes and
            // zone ids only, and are part of the chain hash.
            counts.RememberedFactors = await context
                .Set<RememberedFactorRecord>()
                .Where(row => row.AccountKey == key)
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (map.NetworkZones && !scope.Probe)
        {
            // A runtime block stays, as the audit events of its changes do;
            // only the author key goes, so the block no longer names the
            // erased subject. The version moves with it, so a writer that
            // read the row before cannot put the key back.
            string[] authors =
            [
                .. scope.ActorKeys.Where(actor => actor.Length <= 64),
                key,
            ];
            counts.BlockAuthors = await context
                .Set<NetworkZoneRecord>()
                .Where(row =>
                    row.Kind == AccessRowKinds.Block
                    && row.AuthorKey != null
                    && authors.Contains(row.AuthorKey!)
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.AuthorKey, (string?)null)
                            .SetProperty(
                                row => row.Version,
                                row => row.Version + 1
                            ),
                    cancellationToken
                );
        }
        if (map.AccessContext && !scope.Probe)
        {
            string[] owners =
            [
                .. scope.ActorKeys.Where(actor => actor.Length <= 64),
                key,
            ];
            counts.AccessContext = await context
                .Set<AuthenticationAccessContextRecord>()
                .Where(row => owners.Contains(row.AccountKey!))
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (!scope.Probe)
        {
            counts.Accounts = await context
                .Set<AuthenticationAccountRecord>()
                .Where(row => row.Key == key)
                .ExecuteDeleteAsync(cancellationToken);
        }
        counts.EventWritten = await AddErasureEventAsync(
            context,
            scope,
            actorKey,
            preflight,
            cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        return counts;
    }

    // One event per ErasureId. An existing row that is this erasure's event
    // means a retry; any other row with the id rolls the whole transaction
    // back (the step-1 check covers the ordinary case, this one races).
    private async Task<bool> AddErasureEventAsync(
        TContext context,
        SubjectErasureScope scope,
        string actorKey,
        SubjectErasurePreflight preflight,
        CancellationToken cancellationToken
    )
    {
        Guid id = scope.ErasureId;
        string authorityHash = AuthenticationRules.Hash(scope.Authority);
        var existing = await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .Where(row => row.Id == id)
            .Select(row => new
            {
                row.EventCode,
                row.AuthorityHash,
                row.AccountKey,
            })
            .FirstOrDefaultAsync(cancellationToken);
        if (existing is not null)
        {
            return
                existing.EventCode == SubjectErasureNames.EventCode
                && existing.AuthorityHash == authorityHash
                && existing.AccountKey == preflight.EventAccountKey
                ? false
                : throw new StrongAuthenticationException(
                    SubjectErasureErrors.InvalidRequest
                );
        }
        // No access context row: it would store the requester's address
        // under the erased key.
        await AddAuditAsync(
            context,
            new AuthenticationAuditRecord
            {
                Id = id,
                AuthorityHash = authorityHash,
                AccountKey = preflight.EventAccountKey,
                EventCode = SubjectErasureNames.EventCode,
                OccurredUtcTicks = _clock.GetUtcNow().UtcTicks,
                ActorKey = actorKey,
            },
            withClient: false,
            cancellationToken: cancellationToken
        );
        return true;
    }

    // Pages of 200 by Key; each payload is decrypted under its purpose and
    // its subject compared ordinally as text, so a payload written with a
    // pre-0.29 user id is matched or skipped, never miscounted. Unreadable
    // counts only payloads that fail to decrypt or parse. With a context
    // the scan reads only rows that expire after scanStart, inside the
    // transaction.
    private async Task<(
        List<string> Keys,
        List<string> Unreadable
    )> ScanChallengesAsync(
        SubjectErasureScope scope,
        (TContext Context, long Since)? inside,
        CancellationToken cancellationToken
    )
    {
        List<string> keys = [];
        List<string> unreadable = [];
        TContext? owned = null;
        try
        {
            TContext context = inside?.Context
                ?? (
                    owned = await factory.CreateDbContextAsync(
                        cancellationToken
                    )
                );
            long since = inside?.Since ?? long.MinValue;
            string? after = null;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string? from = after;
                var rows = await context
                    .Set<AuthenticationChallengeRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.ExpiresUtcTicks >= since
                        && (from == null || row.Key.CompareTo(from) > 0)
                    )
                    .OrderBy(row => row.Key)
                    .Select(row => new { row.Key, row.ProtectedPayload })
                    .Take(ErasurePage)
                    .ToArrayAsync(cancellationToken);
                foreach (var row in rows)
                {
                    bool? match = ChallengeSubject(
                        row.ProtectedPayload,
                        "challenge:" + row.Key,
                        scope.Authority,
                        scope.UserIdText
                    );
                    if (match is null)
                    {
                        unreadable.Add(row.Key);
                    }
                    else if (match.Value)
                    {
                        keys.Add(row.Key);
                    }
                }
                if (rows.Length < ErasurePage)
                {
                    return (keys, unreadable);
                }
                after = rows[^1].Key;
            }
        }
        finally
        {
            if (owned is not null)
            {
                await owned.DisposeAsync();
            }
        }
    }

    // Null when the payload does not decrypt or parse; false for a
    // challenge without a subject or of another subject.
    private bool? ChallengeSubject(
        string payload,
        string purpose,
        string authority,
        string userId
    )
    {
        try
        {
            using var document = JsonDocument.Parse(
                protector.Unprotect(purpose, payload)
            );
            return document.RootElement.TryGetProperty(
                    "Subject",
                    out JsonElement subject
                )
                && subject.ValueKind == JsonValueKind.Object
                && Same(subject, authority, userId);
        }
        catch (Exception error)
            when (error
                    is CryptographicException
                        or JsonException
                        or FormatException
                        or InvalidOperationException
            )
        {
            return null;
        }
    }

    private bool SubjectMatches(
        string payload,
        string purpose,
        string authority,
        string userId
    ) => ChallengeSubject(payload, purpose, authority, userId) is true;

    private static bool Same(
        JsonElement subject,
        string authority,
        string userId
    ) =>
        subject.TryGetProperty("Authority", out JsonElement realm)
        && realm.ValueKind == JsonValueKind.String
        && string.Equals(realm.GetString(), authority, StringComparison.Ordinal)
        && subject.TryGetProperty("UserId", out JsonElement id)
        && id.ValueKind == JsonValueKind.String
        && string.Equals(id.GetString(), userId, StringComparison.Ordinal);

    private static SubjectErasureStoreReport Report(
        string store,
        bool mapped,
        int deleted
    ) =>
        new(
            SubjectErasureNames.Identity,
            store,
            mapped ? SubjectErasureOutcome.Done : SubjectErasureOutcome.Skipped
        )
        {
            Deleted = deleted,
        };

    private sealed class IdentityCounts
    {
        public int Tokens { get; set; }
        public int Sessions { get; set; }
        public int Continuations { get; set; }
        public int OidcLoginIntents { get; set; }
        public int ExternalLoginIntents { get; set; }
        public int Passwords { get; set; }
        public int Credentials { get; set; }
        public int Challenges { get; set; }
        public List<string> UnreadableChallenges { get; set; } = [];
        public int Intents { get; set; }
        public int Limits { get; set; }
        public int ActionConfirmations { get; set; }
        public int RememberedFactors { get; set; }
        public int BlockAuthors { get; set; }
        public int AccessContext { get; set; }
        public int Accounts { get; set; }
        public bool EventWritten { get; set; }

        public override string ToString() => "[identity erasure counts]";
    }

    // Which optional identity tables TContext maps.
    private sealed class ErasureMap(DbContext context)
    {
        public bool Sessions { get; } =
            Maps(context, typeof(InteractiveSessionRecord))
            && Maps(context, typeof(InteractiveSessionTokenRecord));
        public bool Continuations { get; } =
            Maps(context, typeof(LoginContinuationRecord));
        public bool OidcLoginIntents { get; } =
            Maps(context, typeof(OidcLoginIntentRecord));
        public bool ExternalLoginIntents { get; } =
            Maps(context, typeof(ExternalLoginIntentRecord));
        public bool Passwords { get; } =
            Maps(context, typeof(AuthenticationPasswordRecord));
        public bool Challenges { get; } =
            Maps(context, typeof(AuthenticationChallengeRecord));
        public bool Intents { get; } =
            Maps(context, typeof(OneTimeIntentRecord));
        public bool Limits { get; } = Maps(context, typeof(ActionLimitRecord));
        public bool ActionConfirmations { get; } =
            Maps(context, typeof(ActionConfirmationRecord));
        public bool RememberedFactors { get; } =
            Maps(context, typeof(RememberedFactorRecord));
        public bool NetworkZones { get; } =
            Maps(context, typeof(NetworkZoneRecord));
        public bool AccessContext { get; } =
            Maps(context, typeof(AuthenticationAccessContextRecord));

        public override string ToString() => "[identity erasure map]";

        private static bool Maps(DbContext context, Type type) =>
            context.Model.FindEntityType(type) is not null;
    }
}

// The row digest of an action limit; EfActionLimiter and the erasure share
// it, so the erasure always finds the rows the limiter writes.
internal static class ActionLimitDigest
{
    public static string KeyHash(
        ReadOnlySpan<byte> key,
        string name,
        long windowTicks,
        string partition
    ) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                key,
                Encoding.UTF8.GetBytes(
                    string.Join(
                        '\0',
                        "action-limit",
                        name,
                        windowTicks.ToString(CultureInfo.InvariantCulture),
                        partition
                    )
                )
            )
        );

    // The digests of every subject-keyed and login-keyed family Tasselli
    // writes, under every window configured now (design 3.1.1). Pair rows
    // mix in the client network, and those of the step-up codes the session,
    // and cannot be recomputed: they expire.
    public static ImmutableArray<string> Erasure(
        ImmutableArray<byte> partitionKey,
        string accountKey,
        ImmutableArray<string> logins,
        PasswordCredentialOptions passwords,
        TasselliIdentityOptions identity,
        TasselliEmailConfirmationOptions confirmation,
        AccessLimitOptions? access = null,
        DeviceKeyOptions? deviceKeys = null,
        DeviceKeyApprovalOptions? approvals = null,
        ApprovalPushOptions? push = null
    )
    {
        byte[] key = [.. partitionKey];
        HashSet<string> digests = new(StringComparer.Ordinal);
        void Add(
            string name,
            string partition,
            ImmutableArray<AttemptLimit> limits
        )
        {
            foreach (AttemptLimit limit in limits.IsDefault ? [] : limits)
            {
                digests.Add(KeyHash(key, name, limit.Window.Ticks, partition));
            }
        }
        Add("password.reauth", accountKey, passwords.ReauthSubjectLimits);
        Add(
            PasswordCredentialService.AccountLimitKey,
            accountKey,
            passwords.LoginNameLimits
        );
        Add("password.reset.account", accountKey, passwords.ResetAccountLimits);
        Add(
            "mfa.login.subject",
            accountKey,
            identity.SecondFactorSubjectLimits
        );
        Add(
            StepUpLimit.SubjectKey,
            accountKey,
            identity.SecondFactorSubjectLimits
        );
        Add("email-link.account", accountKey, identity.EmailLink.AccountLimits);
        Add("factor.rename.subject", accountKey, [identity.FactorRenameLimit]);
        if (access is not null)
        {
            Add(
                AccessLimitOptions.ZoneTestKey,
                accountKey,
                [access.ZoneTestLimit]
            );
        }
        if (deviceKeys is not null)
        {
            Add(
                DeviceKeyOptions.EnrollmentKey,
                accountKey,
                [deviceKeys.EnrollmentLimit]
            );
        }
        if (approvals is not null)
        {
            Add(
                DeviceKeyApprovalOptions.BeginKey,
                accountKey,
                [approvals.BeginLimit]
            );
        }
        if (push is not null)
        {
            Add(ApprovalPushOptions.WakeKey, accountKey, [push.WakeLimit]);
        }
        Add(
            "email-confirmation.account",
            accountKey,
            confirmation.AccountLimits
        );
        Add(
            EmailConfirmationService.NewAddressAccountKey,
            accountKey,
            confirmation.NewAddressAccountLimits
        );
        foreach (string login in logins)
        {
            if (PasswordCredentialService.Login(login) is not { } normalized)
            {
                continue;
            }
            string partition = AuthenticationRules.Hash(
                normalized.ToUpperInvariant()
            );
            Add("password.login.name", partition, passwords.LoginNameLimits);
            Add(
                PasswordCredentialService.AccountLimitKey,
                PasswordCredentialService.AbsentAccount(partition),
                passwords.LoginNameLimits
            );
            Add("password.reset.login", partition, passwords.ResetLoginLimits);
            Add("email-link.login", partition, identity.EmailLink.LoginLimits);
            Add(
                "email-confirmation.address",
                EmailConfirmationService.AddressPartition(normalized),
                confirmation.AddressLimits
            );
            Add(
                EmailConfirmationService.NewAddressKey,
                EmailConfirmationService.AddressPartition(normalized),
                confirmation.NewAddressLimits
            );
        }
        CryptographicOperations.ZeroMemory(key);
        return [.. digests];
    }
}

// The registered identity stage: the host's own store instance, so the
// event gets the host's partition resolver, chain options and observers.
// A registered intent store, action limiter or access context store whose
// rows live outside TContext fails its table (fail closed): the run stays
// Incomplete instead of reporting rows it never reached as handled.
internal sealed class EfIdentityErasure<TContext>(
    IStrongAuthenticationStore store,
    IOptions<ActionLimiterOptions> limits,
    IOptions<PasswordCredentialOptions> passwords,
    IOptions<TasselliIdentityOptions> identity,
    IServiceProvider services
) : ISubjectErasureIdentity
    where TContext : DbContext
{
    private readonly EfStrongAuthenticationStore<TContext> _store =
        store as EfStrongAuthenticationStore<TContext>
        ?? throw new InvalidOperationException(
            "AddTasselliIdentityErasure needs AddStrongAuthenticationStore over the same context."
        );

    public Task<SubjectErasurePreflight> PreflightAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    ) => _store.ErasurePreflightAsync(scope, cancellationToken);

    public async Task<SubjectErasureIdentityResult> EraseAsync(
        SubjectErasureScope scope,
        string actorKey,
        SubjectErasurePreflight preflight,
        CancellationToken cancellationToken
    )
    {
        ActionLimiterOptions limiter = limits.Value;
        ImmutableArray<string> digests = default;
        LoginOwnership logins = new([], 0, false);
        if (limiter.IsValid())
        {
            logins = await OwnLoginsAsync(scope, cancellationToken);
            digests = ActionLimitDigest.Erasure(
                limiter.PartitionKey,
                scope.AccountKey,
                logins.Kept,
                passwords.Value,
                identity.Value,
                services
                    .GetService<IOptions<TasselliEmailConfirmationOptions>>()
                    ?.Value
                    ?? new(),
                services.GetService<IOptions<AccessLimitOptions>>()?.Value
                    ?? new(),
                services.GetService<IOptions<DeviceKeyOptions>>()?.Value
                    ?? new(),
                services.GetService<IOptions<DeviceKeyApprovalOptions>>()?.Value
                    ?? new(),
                services.GetService<IOptions<ApprovalPushOptions>>()?.Value
                    ?? new()
            );
        }
        SubjectErasureIdentityResult result = await _store.EraseIdentityAsync(
            scope,
            actorKey,
            preflight,
            digests,
            cancellationToken
        );
        return result with
        {
            Stores =
            [
                .. result
                    .Stores.Select(Reached)
                    .Select(report =>
                        logins.Unchecked
                        && report.Store == "action_limits"
                        && report.Outcome == SubjectErasureOutcome.Done
                            ? report with
                            {
                                Outcome = SubjectErasureOutcome.Partial,
                            }
                            : report
                    ),
            ],
            LoginsSkipped = logins.Skipped,
        };
    }

    public Task<bool> AccountExistsAsync(
        string accountKey,
        CancellationToken cancellationToken
    ) => _store.ErasureAccountExistsAsync(accountKey, cancellationToken);

    public Task<LegacySubjectBinding> BindLegacyAsync(
        string authority,
        string legacyUserId,
        string accountKey,
        string? tenantPartition,
        CancellationToken cancellationToken
    ) =>
        _store.BindLegacySubjectAsync(
            authority,
            legacyUserId,
            accountKey,
            tenantPartition,
            cancellationToken
        );

    public override string ToString() => "[identity erasure]";

    // A login the product resolves to another account now (a recycled
    // address, a reused username) keys that person's attempt limits:
    // deleting them would reset a live account's brute-force counters. Only
    // logins the resolver does not know or resolves to this subject are
    // erased. A resolver that throws leaves the login's rows in place and
    // the action_limits store Partial, so the run stays Incomplete. Without
    // a resolver no account owns a login and every one is erased.
    private async Task<LoginOwnership> OwnLoginsAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        IAuthenticationAccountResolver? resolver =
            services.GetService<IAuthenticationAccountResolver>();
        if (resolver is null || scope.Logins.IsDefaultOrEmpty)
        {
            return new(scope.Logins.IsDefault ? [] : scope.Logins, 0, false);
        }
        List<string> kept = [];
        int skipped = 0;
        bool unknown = false;
        // Spellings the digests treat as one login are resolved and counted
        // once.
        foreach (
            IGrouping<string?, string> spellings in scope.Logins.GroupBy(
                login =>
                    PasswordCredentialService.Login(login)?.ToUpperInvariant(),
                StringComparer.Ordinal
            )
        )
        {
            // The digests skip a login the resolver would never see.
            if (
                spellings.Key is null
                || PasswordCredentialService.Login(spellings.First())
                    is not { } normalized
            )
            {
                kept.AddRange(spellings);
                continue;
            }
            AccountResolution? owner;
            try
            {
                owner = await resolver.ResolveLoginAsync(
                    normalized,
                    cancellationToken
                );
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                skipped++;
                unknown = true;
                continue;
            }
            if (owner is null || Owns(owner.Subject, scope.AccountKey))
            {
                kept.AddRange(spellings);
            }
            else
            {
                skipped++;
            }
        }
        return new([.. kept], skipped, unknown);
    }

    private static bool Owns(AuthenticationSubject? subject, string accountKey)
    {
        try
        {
            return subject is not null
                && string.Equals(
                    AuthenticationRules.SubjectKey(subject),
                    accountKey,
                    StringComparison.Ordinal
                );
        }
        catch (Exception error)
            when (error is StrongAuthenticationException or ArgumentException)
        {
            return false;
        }
    }

    private SubjectErasureStoreReport Reached(SubjectErasureStoreReport report)
    {
        bool registered;
        bool own;
        switch (report.Store)
        {
            case "one_time_intents":
                IOneTimeIntentStore? intents =
                    services.GetService<IOneTimeIntentStore>();
                registered = intents is not null;
                own = intents is EfOneTimeIntentStore<TContext>;
                break;
            case "authentication_oidc_login_intents":
                IOidcLoginIntentStore? oidc =
                    services.GetService<IOidcLoginIntentStore>();
                registered = oidc is not null;
                own = oidc is EfOidcLoginIntentStore<TContext>;
                break;
            case "authentication_external_login_intents":
                IExternalLoginIntentStore? external =
                    services.GetService<IExternalLoginIntentStore>();
                registered = external is not null;
                own = external is EfExternalLoginIntentStore<TContext>;
                break;
            case "action_limits":
                IActionLimiter? limiter = services.GetService<IActionLimiter>();
                registered = limiter is not null;
                own = limiter is EfActionLimiter<TContext>;
                break;
            case "authentication_action_confirmations":
                IActionConfirmationStore? confirmations =
                    services.GetService<IActionConfirmationStore>();
                registered = confirmations is not null;
                own = confirmations is EfActionConfirmationStore<TContext>;
                break;
            case "authentication_remembered_factors":
                IRememberedFactorStore? remembered =
                    services.GetService<IRememberedFactorStore>();
                own = remembered is EfRememberedFactorStore<TContext>;
                // A host without RememberedFactor need not map the table: the
                // store of this context that finds none has nothing to erase.
                registered =
                    remembered is not null
                    && !(
                        own && report.Outcome == SubjectErasureOutcome.Skipped
                    );
                break;
            case "authentication_network_zones":
                IAccessPolicyStore? policy =
                    services.GetService<IAccessPolicyStore>();
                registered = policy is not null;
                own = policy is EfAccessPolicyStore<TContext>;
                break;
            case "authentication_access_context":
                IAccessContextStore? access =
                    services.GetService<IAccessContextStore>();
                registered = access is not null;
                own = access is EfStrongAuthenticationStore<TContext>;
                break;
            default:
                return report;
        }
        bool reached = own && report.Outcome != SubjectErasureOutcome.Skipped;
        if (!registered || reached)
        {
            return report;
        }
        return report with
        {
            Outcome = SubjectErasureOutcome.Failed,
            ErrorCode = SubjectErasureErrors.StoreUnreachable,
        };
    }

    private sealed record LoginOwnership(
        ImmutableArray<string> Kept,
        int Skipped,
        bool Unchecked
    );
}
