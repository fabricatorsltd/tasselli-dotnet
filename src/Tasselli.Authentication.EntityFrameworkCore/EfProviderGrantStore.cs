using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

// What a subject erasure did to the subject's grants: rows deleted (revoked,
// abandoned or unreadable), rows kept for a rerun and the longest delay a
// provider asked for.
internal readonly record struct ProviderGrantErasure(
    int Deleted,
    int Kept,
    TimeSpan? RerunAfter
)
{
    // Of those kept, the ones that no key of this process can check.
    public int Unreadable { get; init; }
}

// The counters of the grant store, on the Tasselli.Authentication meter.
// Created at first use, so a host without the store never makes them.
internal static class ProviderGrantTelemetry
{
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    internal static readonly UpDownCounter<long> Pending =
        Telemetry.CreateUpDownCounter<long>(
            "tasselli.provider_grants.pending",
            description: "Provider grant rows waiting for revocation, as this node saw them change."
        );

    internal static readonly Counter<long> UnboundLink =
        Telemetry.CreateCounter<long>(
            "tasselli.provider_grants.unbound_link",
            description: "Link tokens the provider grant store refused because no subject was named."
        );
}

// The provider grant store of RFC 0009 on provider_grants: the sink that
// keeps the revocation material of each external account and OAuth client,
// encrypted, bound to the local subject; the unlink queue; the pruner pass;
// the subject erasure. It keeps three promises.
//   1. One row per authority, account and OAuth client. A new login replaces
//      that row's material and never revokes the replaced token (Google ends
//      the whole grant on any revocation), keeps an existing binding when it
//      names no subject, and puts a pending row back to Active.
//   2. A row is deleted only after the provider revoked it or said it was
//      already invalid, or with an Authentication.ProviderGrantAbandoned
//      audit row and the tasselli.provider-token.abandoned signal. The
//      pruner never deletes a row it cannot read; only an erasure does.
//   3. Every delete and its audit row commit in one transaction, and the
//      audit row is written only by the writer whose conditional delete
//      affected the row, so the pruner and an erasure racing on one row
//      audit it once.
// No token, provider subject or client id reaches a log, a tag, a signal or an audit
// row; the logs name the provider id and an outcome. AccountHash is an
// HMAC-SHA256 under a random key of the authority, kept wrapped with the
// host's ISecretProtector in a key row of the table itself (State KeyRow), so
// a reader of the database cannot map a row back to a public provider id.
// The key row is never deleted and never replaced; each process wraps it
// again with the current key on its first read, as each login does for its
// payload. A node that cannot read it revokes and deletes nothing.
internal sealed class EfProviderGrantStore<TContext>
    : IProviderGrantStore,
        IProviderTokenSink,
        IProviderGrantHostedStore
    where TContext : DbContext
{
    private const int Active = 0;
    private const int Pending = 1;
    private const int KeyRow = 2;
    private const string KeyHash = "account-hash-key";
    private const string KeyClient = "tasselli";
    private const int KeyBytes = 32;
    private const int MaximumText = 16_384;
    private const int PayloadVersion = 1;

    private static readonly TimeSpan Lease = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan FirstBackoff = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan MaximumBackoff = TimeSpan.FromHours(6);
    private static readonly TimeSpan UnreadableDelay = TimeSpan.FromHours(6);
    private static readonly TimeSpan MinimumRerun = TimeSpan.FromMinutes(5);

    // The cap the built-in revocation service puts on a provider's
    // Retry-After (Rfc7009Client), applied again to any host revocation.
    private static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromDays(1);
    private static readonly TimeSpan LogWindow = TimeSpan.FromHours(1);

    private readonly IDbContextFactory<TContext> _factory;
    private readonly ISecretProtector _secrets;
    private readonly EfStrongAuthenticationStore<TContext> _audit;
    private readonly string _authority;
    private readonly ProviderGrantStoreOptions _options;
    private readonly TimeProvider _time;
    private readonly ProviderGrantWake? _wake;
    private readonly Func<ISecuritySignalWriter?> _signals;
    private readonly ILogger _logger;

    // The last time each rate-limited log line was written: a few entries per
    // provider id the host configured, so it stays as small as the provider
    // list.
    private readonly ConcurrentDictionary<string, DateTimeOffset> _logged =
        new();
    private byte[]? _hashKey;

    internal EfProviderGrantStore(
        IDbContextFactory<TContext> factory,
        ISecretProtector secrets,
        EfStrongAuthenticationStore<TContext> audit,
        string authority,
        IOptions<ProviderGrantStoreOptions> options,
        TimeProvider? time = null,
        ProviderGrantWake? wake = null,
        Func<ISecuritySignalWriter?>? signals = null,
        ILogger? logger = null
    )
    {
        ArgumentNullException.ThrowIfNull(factory);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(options);
        _factory = factory;
        _secrets = secrets;
        _audit = audit;
        _authority = AuthenticationRules.Text(authority, 128);
        _options = options.Value;
        _time = time ?? TimeProvider.System;
        _wake = wake;
        _signals = signals ?? (() => null);
        _logger = logger ?? NullLogger.Instance;
    }

    // The sink: keeps the refresh token, or an access token that does not
    // expire, of a completed Login or Link. A Link that names no subject is
    // not stored.
    public async Task AcceptAsync(
        ProviderTokens tokens,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(tokens);
        string token;
        ProviderTokenType type;
        if (tokens.RevealRefreshToken() is { } refresh)
        {
            (token, type) = (refresh, ProviderTokenType.RefreshToken);
        }
        else if (
            tokens.RevealAccessToken() is { } access
            && tokens.AccessTokenExpiresAt is null
        )
        {
            // A token that expires is no revocation material.
            (token, type) = (access, ProviderTokenType.AccessToken);
        }
        else
        {
            return;
        }
        ProviderAccountKey account = tokens.Account;
        if (
            tokens.Purpose
                is not (OidcLoginPurpose.Login or OidcLoginPurpose.Link)
            || !ValidToken(token)
            || !ValidAccount(account, tokens.OAuthClientId)
        )
        {
            return;
        }
        if (tokens.Purpose == OidcLoginPurpose.Link && tokens.Subject is null)
        {
            RefuseUnboundLink(account.ProviderId);
            return;
        }
        string? subjectKey = tokens.Subject is { } subject
            ? AuthenticationRules.SubjectKey(subject)
            : null;
        byte[]? hashKey = await LoadHashKeyAsync(true, cancellationToken);
        if (hashKey is null)
        {
            // The capture counts the throw; the log says why, once an hour.
            if (FirstInWindow("key-write"))
            {
                _logger.LogWarning(
                    "The provider grant account hash key cannot be read, so a provider token of {ProviderId} was not stored; check the data protection key ring, or restore a missing key row from a backup.",
                    account.ProviderId
                );
            }
            throw KeyUnreadableError();
        }
        string hash = AccountHash(hashKey, account);
        string client = tokens.OAuthClientId;
        string payload = Protect(account, token);
        long received = tokens.ReceivedAt.UtcTicks;
        bool moved = false;
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                bool wasPending = await _audit.ProviderGrantTransactionAsync(
                    async context =>
                    {
                        moved = false;
                        await LockRowAsync(
                            context,
                            hash,
                            client,
                            cancellationToken
                        );
                        ProviderGrantRecord? row = await context
                            .Set<ProviderGrantRecord>()
                            .SingleOrDefaultAsync(
                                value =>
                                    value.Authority == _authority
                                    && value.AccountHash == hash
                                    && value.OAuthClientId == client,
                                cancellationToken
                            );
                        if (row is null)
                        {
                            context.Add(
                                new ProviderGrantRecord
                                {
                                    Id = Guid.NewGuid(),
                                    Authority = _authority,
                                    AccountHash = hash,
                                    ProviderId = account.ProviderId,
                                    OAuthClientId = client,
                                    TokenType = (int)type,
                                    Purpose = (int)tokens.Purpose,
                                    SubjectKey = subjectKey,
                                    State = Active,
                                    ReceivedUtcTicks = received,
                                    ProtectedPayload = payload,
                                }
                            );
                            await Stored(
                                context,
                                subjectKey,
                                tokens.ReceivedAt,
                                cancellationToken
                            );
                            return false;
                        }
                        bool pending = row.State == Pending;
                        moved =
                            subjectKey is not null
                            && row.SubjectKey is not null
                            && row.SubjectKey != subjectKey;
                        // An access token never displaces a refresh token: a
                        // returning Google user arrives without one. The login
                        // still binds the row and takes a queued one back, as a
                        // replacement would: revoking the kept token would end
                        // the grant this login uses.
                        if (
                            type == ProviderTokenType.AccessToken
                            && row.TokenType
                                == (int)ProviderTokenType.RefreshToken
                        )
                        {
                            // A binding that changes is audited as the
                            // replacement below would be.
                            bool rebound =
                                subjectKey is not null
                                && row.SubjectKey != subjectKey;
                            if (pending)
                            {
                                row.SubjectKey = subjectKey;
                                row.Version++;
                                row.State = Active;
                                row.Attempts = 0;
                                row.ReceivedUtcTicks = received;
                                row.NextAttemptUtcTicks = 0;
                            }
                            else if (subjectKey is not null)
                            {
                                row.SubjectKey = subjectKey;
                                row.Version++;
                            }
                            if (rebound)
                            {
                                await Stored(
                                    context,
                                    subjectKey,
                                    tokens.ReceivedAt,
                                    cancellationToken
                                );
                            }
                            else
                            {
                                await context.SaveChangesAsync(
                                    cancellationToken
                                );
                            }
                            return pending;
                        }
                        row.TokenType = (int)type;
                        row.Purpose = (int)tokens.Purpose;
                        // A queued row (its provider was unlinked) that gets tokens
                        // from a login with no subject belongs to no one yet.
                        row.SubjectKey = subjectKey
                            ?? (pending ? null : row.SubjectKey);
                        row.Version++;
                        row.State = Active;
                        row.Attempts = 0;
                        row.ReceivedUtcTicks = received;
                        row.NextAttemptUtcTicks = 0;
                        row.ProtectedPayload = payload;
                        await Stored(
                            context,
                            row.SubjectKey,
                            tokens.ReceivedAt,
                            cancellationToken
                        );
                        return pending;
                    },
                    cancellationToken
                );
                if (wasPending)
                {
                    ProviderGrantTelemetry.Pending.Add(-1);
                }
                if (moved)
                {
                    Moved(account.ProviderId, 1);
                }
                return;
            }
            // A concurrent first login for the same account and client wins
            // the unique index, another writer changed the row, or the pruner
            // deleted it under us: read again and replace.
            catch (DbUpdateException) when (attempt < 4) { }
        }
    }

    public async Task BindAsync(
        ProviderAccountKey account,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(subject);
        string key = AuthenticationRules.SubjectKey(subject);
        string hash = AccountHash(
            await HashKeyAsync(cancellationToken),
            account
        );
        DateTimeOffset now = _time.GetUtcNow();
        // Every Active row of the account not bound to the subject yet, bound
        // to no one or to someone else: the registration made the provider
        // account the subject's, and links are keyed by the same account, so a
        // row still bound to an earlier owner (an erasure that could not
        // revoke, a link removed outside the unlink route) is stale. A row the
        // pruner queued stays queued. Each row bound writes its Stored audit
        // row for the subject, in the same transaction.
        int moved = 0;
        await _audit.ProviderGrantTransactionAsync(
            async context =>
            {
                // Rows taken from an earlier owner, for the log line below.
                moved = await context
                    .Set<ProviderGrantRecord>()
                    .CountAsync(
                        row =>
                            row.Authority == _authority
                            && row.AccountHash == hash
                            && row.State == Active
                            && row.SubjectKey != null
                            && row.SubjectKey != key,
                        cancellationToken
                    );
                int bound = await context
                    .Set<ProviderGrantRecord>()
                    .Where(row =>
                        row.Authority == _authority
                        && row.AccountHash == hash
                        && row.State == Active
                        && (row.SubjectKey == null || row.SubjectKey != key)
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(row => row.SubjectKey, key)
                                .SetProperty(
                                    row => row.Version,
                                    row => row.Version + 1
                                ),
                        cancellationToken
                    );
                for (int written = 0; written < bound; written++)
                {
                    await _audit.AddProviderGrantAuditAsync(
                        context,
                        _authority,
                        key,
                        EfStrongAuthenticationStore<TContext>.ProviderGrantStored,
                        now,
                        cancellationToken
                    );
                }
                await context.SaveChangesAsync(cancellationToken);
                return bound;
            },
            cancellationToken
        );
        if (moved > 0)
        {
            Moved(account.ProviderId, moved);
        }
    }

    public async Task QueueRevocationAsync(
        AuthenticationSubject subject,
        string? providerId,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        string key = AuthenticationRules.SubjectKey(subject);
        long ticks = _time.GetUtcNow().UtcTicks;
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        int queued = await context
            .Set<ProviderGrantRecord>()
            .Where(row =>
                row.Authority == _authority
                && row.SubjectKey == key
                && row.State == Active
                && (providerId == null || row.ProviderId == providerId)
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.State, Pending)
                        .SetProperty(row => row.Attempts, 0)
                        .SetProperty(row => row.NextAttemptUtcTicks, ticks)
                        .SetProperty(
                            row => row.Version,
                            row => row.Version + 1
                        ),
                cancellationToken
            );
        if (queued > 0)
        {
            ProviderGrantTelemetry.Pending.Add(queued);
            _wake?.Signal();
        }
    }

    public async Task ReplaceAsync(
        ProviderAccountKey account,
        string oauthClientId,
        string token,
        ProviderTokenType type,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(account);
        if (
            !ValidToken(token)
            || !Enum.IsDefined(type)
            || !ValidAccount(account, oauthClientId)
        )
        {
            throw new ArgumentException("Invalid provider grant material.");
        }
        string hash = AccountHash(
            await HashKeyAsync(cancellationToken),
            account
        );
        string payload = Protect(account, token);
        DateTimeOffset now = _time.GetUtcNow();
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                await _audit.ProviderGrantTransactionAsync(
                    async context =>
                    {
                        await LockRowAsync(
                            context,
                            hash,
                            oauthClientId,
                            cancellationToken
                        );
                        ProviderGrantRecord? row = await context
                            .Set<ProviderGrantRecord>()
                            .SingleOrDefaultAsync(
                                value =>
                                    value.Authority == _authority
                                    && value.AccountHash == hash
                                    && value.OAuthClientId == oauthClientId,
                                cancellationToken
                            );
                        if (row is null)
                        {
                            return false;
                        }
                        row.TokenType = (int)type;
                        row.ProtectedPayload = payload;
                        row.Version++;
                        await Stored(
                            context,
                            row.SubjectKey,
                            now,
                            cancellationToken
                        );
                        return true;
                    },
                    cancellationToken
                );
                return;
            }
            // A login, a binding, the pruner or an erasure changed or deleted
            // the row between the read and the save: read again, and leave a
            // row that no longer exists alone.
            catch (DbUpdateConcurrencyException) when (attempt < 4) { }
        }
    }

    // The pruner pass: unbound Login rows past their lifetime join the queue
    // (an unowned grant is what this store exists to avoid), then due rows
    // are claimed and revoked, at most batchSize.
    public async Task<int> PassAsync(
        IProviderTokenRevocation revocation,
        int batchSize,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(revocation);
        DateTimeOffset now = _time.GetUtcNow();
        long ticks = now.UtcTicks;
        long unbound = (now - _options.UnboundLifetime).UtcTicks;
        byte[]? hashKey = await LoadHashKeyAsync(false, cancellationToken);
        // A key row this node cannot read, or a missing one with grants
        // left, says nothing about the payloads: touch no row until it can.
        if (hashKey is null)
        {
            if (await AnyRowAsync(cancellationToken))
            {
                KeyUnreadable();
            }
            return 0;
        }
        List<(Guid Id, long Due)> due;
        await using (
            TContext context = await _factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            int expired = await context
                .Set<ProviderGrantRecord>()
                .Where(row =>
                    row.Authority == _authority
                    && row.SubjectKey == null
                    && row.State == Active
                    && row.ReceivedUtcTicks <= unbound
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.State, Pending)
                            .SetProperty(row => row.Attempts, 0)
                            .SetProperty(row => row.NextAttemptUtcTicks, ticks)
                            .SetProperty(
                                row => row.Version,
                                row => row.Version + 1
                            ),
                    cancellationToken
                );
            if (expired > 0)
            {
                ProviderGrantTelemetry.Pending.Add(expired);
            }
            due =
            [
                .. (
                    await context
                        .Set<ProviderGrantRecord>()
                        .AsNoTracking()
                        .Where(row =>
                            row.Authority == _authority
                            && row.State == Pending
                            && row.NextAttemptUtcTicks <= ticks
                        )
                        .OrderBy(row => row.NextAttemptUtcTicks)
                        .Take(batchSize)
                        .Select(row => new { row.Id, row.NextAttemptUtcTicks })
                        .ToListAsync(cancellationToken)
                ).Select(row => (row.Id, row.NextAttemptUtcTicks)),
            ];
        }
        int handled = 0;
        foreach ((Guid id, long seen) in due)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Claim: a conditional update of the due time, so two nodes do
            // not revoke one row in one pass.
            DateTimeOffset claimedAt = _time.GetUtcNow();
            long lease = (claimedAt + Lease).UtcTicks;
            await using TContext context = await _factory.CreateDbContextAsync(
                cancellationToken
            );
            int claimed = await context
                .Set<ProviderGrantRecord>()
                .Where(row =>
                    row.Id == id
                    && row.State == Pending
                    && row.NextAttemptUtcTicks == seen
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.NextAttemptUtcTicks,
                            lease
                        ),
                    cancellationToken
                );
            if (claimed != 1)
            {
                continue;
            }
            ProviderGrantRecord? row = await context
                .Set<ProviderGrantRecord>()
                .AsNoTracking()
                .SingleOrDefaultAsync(
                    value => value.Id == id,
                    cancellationToken
                );
            if (row is null)
            {
                continue;
            }
            handled++;
            await PruneAsync(
                row,
                lease,
                revocation,
                claimedAt,
                hashKey,
                cancellationToken
            );
        }
        return handled;
    }

    // Revokes and deletes every row bound to the subject, for the erasure
    // participant. Rejected and Unavailable keep the row and report a rerun,
    // unless DeleteUnrevokedOnErasure deletes it as abandoned.
    internal async Task<ProviderGrantErasure> EraseSubjectAsync(
        AuthenticationSubject subject,
        IProviderTokenRevocation revocation,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(revocation);
        string key = AuthenticationRules.SubjectKey(subject);
        byte[]? hashKey = await LoadHashKeyAsync(false, cancellationToken);
        if (hashKey is null)
        {
            // Without the key no row can be checked, but its payload may
            // still be revocable: keep every row and ask for a rerun, never
            // delete one as abandoned for a key row this node cannot read.
            await using TContext context = await _factory.CreateDbContextAsync(
                cancellationToken
            );
            int bound = await context
                .Set<ProviderGrantRecord>()
                .CountAsync(
                    row => row.Authority == _authority && row.SubjectKey == key,
                    cancellationToken
                );
            if (bound == 0)
            {
                return new(0, 0, null);
            }
            KeyUnreadable();
            return new(0, bound, UnreadableDelay) { Unreadable = bound };
        }
        int deleted = 0;
        int kept = 0;
        int unreadable = 0;
        TimeSpan? rerun = null;
        Guid after = Guid.Empty;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            List<ProviderGrantRecord> rows;
            await using (
                TContext context = await _factory.CreateDbContextAsync(
                    cancellationToken
                )
            )
            {
                rows = await context
                    .Set<ProviderGrantRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.Authority == _authority
                        && row.SubjectKey == key
                        && row.Id.CompareTo(after) > 0
                    )
                    .OrderBy(row => row.Id)
                    .Take(100)
                    .ToListAsync(cancellationToken);
            }
            if (rows.Count == 0)
            {
                break;
            }
            after = rows[^1].Id;
            foreach (ProviderGrantRecord row in rows)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Payload? payload = Read(row, hashKey, out bool lost);
                if (payload is null && !lost)
                {
                    // A key store that does not answer: the token may still
                    // be revocable, so the row waits for a rerun.
                    Unreadable(row.ProviderId);
                    unreadable++;
                    kept++;
                    continue;
                }
                if (payload is null)
                {
                    // Only an erasure deletes what it cannot read: the
                    // subject is going away anyway.
                    if (
                        await RemoveAsync(
                            row,
                            null,
                            now,
                            cancellationToken,
                            EfStrongAuthenticationStore<TContext>.ProviderGrantAbandoned
                        )
                    )
                    {
                        deleted++;
                        Abandoned("unreadable", row, now);
                    }
                    else if (await StillBoundAsync(row, cancellationToken))
                    {
                        kept++;
                    }
                    continue;
                }
                ProviderTokenRevocationResult result = await RevokeAsync(
                    row,
                    payload,
                    revocation,
                    cancellationToken
                );
                Outcome(row.ProviderId, result);
                switch (result.Outcome)
                {
                    case ProviderTokenRevocationOutcome.Revoked
                    or ProviderTokenRevocationOutcome.AlreadyInvalid:
                        if (
                            await RemoveAsync(
                                row,
                                null,
                                now,
                                cancellationToken,
                                EfStrongAuthenticationStore<TContext>.ProviderGrantRevoked
                            )
                        )
                        {
                            deleted++;
                        }
                        else if (await StillBoundAsync(row, cancellationToken))
                        {
                            kept++;
                        }
                        break;
                    case ProviderTokenRevocationOutcome.Unsupported:
                        if (
                            await RemoveAsync(
                                row,
                                null,
                                now,
                                cancellationToken,
                                EfStrongAuthenticationStore<TContext>.ProviderGrantAbandoned
                            )
                        )
                        {
                            deleted++;
                            Abandoned("unsupported", row, now);
                        }
                        else if (await StillBoundAsync(row, cancellationToken))
                        {
                            kept++;
                        }
                        break;
                    default:
                        if (_options.DeleteUnrevokedOnErasure)
                        {
                            if (
                                await RemoveAsync(
                                    row,
                                    null,
                                    now,
                                    cancellationToken,
                                    EfStrongAuthenticationStore<TContext>.ProviderGrantRevocationFailed,
                                    EfStrongAuthenticationStore<TContext>.ProviderGrantAbandoned
                                )
                            )
                            {
                                deleted++;
                                Abandoned("erasure", row, now);
                            }
                            else if (
                                await StillBoundAsync(row, cancellationToken)
                            )
                            {
                                kept++;
                            }
                            break;
                        }
                        await RecordFailureAsync(row, now, cancellationToken);
                        kept++;
                        if (
                            result.RetryAfter is { } wait
                            && wait > (rerun ?? TimeSpan.Zero)
                        )
                        {
                            rerun =
                                wait > MaximumRetryAfter
                                    ? MaximumRetryAfter
                                    : wait;
                        }
                        break;
                }
            }
        }
        return new(
            deleted,
            kept,
            kept == 0
                ? null
                : TimeSpan.FromTicks(
                    Math.Max((rerun ?? TimeSpan.Zero).Ticks, MinimumRerun.Ticks)
                )
        )
        {
            Unreadable = unreadable,
        };
    }

    // One claimed row of the pruner.
    private async Task PruneAsync(
        ProviderGrantRecord row,
        long lease,
        IProviderTokenRevocation revocation,
        DateTimeOffset now,
        byte[]? hashKey,
        CancellationToken cancellationToken
    )
    {
        Payload? payload = Read(row, hashKey, out _);
        if (payload is null)
        {
            // Never deleted here: another node with the key ring may read it.
            // Rescheduled, so it is counted and signalled once per interval.
            await using TContext context = await _factory.CreateDbContextAsync(
                cancellationToken
            );
            long later = (now + UnreadableDelay).UtcTicks;
            await context
                .Set<ProviderGrantRecord>()
                .Where(value =>
                    value.Id == row.Id && value.NextAttemptUtcTicks == lease
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            value => value.NextAttemptUtcTicks,
                            later
                        ),
                    cancellationToken
                );
            Unreadable(row.ProviderId);
            Signal("unreadable", row.ProviderId, row.SubjectKey, now);
            return;
        }
        ProviderTokenRevocationResult result = await RevokeAsync(
            row,
            payload,
            revocation,
            cancellationToken
        );
        Outcome(row.ProviderId, result);
        switch (result.Outcome)
        {
            case ProviderTokenRevocationOutcome.Revoked
            or ProviderTokenRevocationOutcome.AlreadyInvalid:
                await RemoveAsync(
                    row,
                    lease,
                    now,
                    cancellationToken,
                    EfStrongAuthenticationStore<TContext>.ProviderGrantRevoked
                );
                break;
            case ProviderTokenRevocationOutcome.Unsupported:
                if (
                    await RemoveAsync(
                        row,
                        lease,
                        now,
                        cancellationToken,
                        EfStrongAuthenticationStore<TContext>.ProviderGrantAbandoned
                    )
                )
                {
                    Abandoned("unsupported", row, now);
                }
                break;
            default:
                int attempts = row.Attempts + 1;
                if (attempts >= _options.MaximumUnlinkAttempts)
                {
                    if (
                        await RemoveAsync(
                            row,
                            lease,
                            now,
                            cancellationToken,
                            EfStrongAuthenticationStore<TContext>.ProviderGrantRevocationFailed,
                            EfStrongAuthenticationStore<TContext>.ProviderGrantAbandoned
                        )
                    )
                    {
                        Abandoned("exhausted", row, now);
                    }
                    break;
                }
                TimeSpan delay = Backoff(attempts);
                if (result.RetryAfter is { } wait && wait > delay)
                {
                    delay = wait > MaximumRetryAfter ? MaximumRetryAfter : wait;
                }
                await RetryLaterAsync(
                    row,
                    lease,
                    attempts,
                    (now + delay).UtcTicks,
                    now,
                    cancellationToken
                );
                break;
        }
    }

    private async Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderGrantRecord row,
        Payload payload,
        IProviderTokenRevocation revocation,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await revocation.RevokeAsync(
                new ProviderTokenRevocationRequest(
                    Account(row, payload),
                    row.OAuthClientId,
                    payload.Token,
                    (ProviderTokenType)row.TokenType
                ),
                cancellationToken
            );
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            // A revocation never throws for a provider answer; anything that
            // does is a failure to retry, not a verdict on the grant.
            return new(ProviderTokenRevocationOutcome.Unavailable);
        }
    }

    // Deletes the row and writes its audit rows in one transaction, and only
    // when this call's delete affected the row: with a lease, only the node
    // that holds it; without one, whoever finds it.
    private async Task<bool> RemoveAsync(
        ProviderGrantRecord row,
        long? lease,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        params string[] codes
    )
    {
        Guid id = row.Id;
        long version = row.Version;
        bool removed = await _audit.ProviderGrantTransactionAsync(
            async context =>
            {
                IQueryable<ProviderGrantRecord> rows = context
                    .Set<ProviderGrantRecord>()
                    .Where(value => value.Id == id && value.Version == version);
                if (lease is { } held)
                {
                    rows = rows.Where(value =>
                        value.State == Pending
                        && value.NextAttemptUtcTicks == held
                    );
                }
                if (await rows.ExecuteDeleteAsync(cancellationToken) != 1)
                {
                    return false;
                }
                foreach (string code in codes)
                {
                    await _audit.AddProviderGrantAuditAsync(
                        context,
                        _authority,
                        row.SubjectKey,
                        code,
                        now,
                        cancellationToken
                    );
                }
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
        if (removed && row.State == Pending)
        {
            ProviderGrantTelemetry.Pending.Add(-1);
        }
        return removed;
    }

    // After an erasure's delete affected nothing: true when the row is still
    // the subject's, so a replacement since the read (a new version) is kept
    // for the rerun instead of being reported as done. A row that is gone was
    // deleted and audited by the pruner.
    private async Task<bool> StillBoundAsync(
        ProviderGrantRecord row,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Set<ProviderGrantRecord>()
            .AnyAsync(
                value =>
                    value.Id == row.Id && value.SubjectKey == row.SubjectKey,
                cancellationToken
            );
    }

    // One failed attempt of a row that stays: its audit row only.
    private Task<bool> RecordFailureAsync(
        ProviderGrantRecord row,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        _audit.ProviderGrantTransactionAsync(
            async context =>
            {
                await _audit.AddProviderGrantAuditAsync(
                    context,
                    _authority,
                    row.SubjectKey,
                    EfStrongAuthenticationStore<TContext>.ProviderGrantRevocationFailed,
                    now,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );

    // A failed attempt of the pruner that is not the last: the new due time
    // and attempt count, with the failure's audit row, under the lease.
    private Task<bool> RetryLaterAsync(
        ProviderGrantRecord row,
        long lease,
        int attempts,
        long next,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        Guid id = row.Id;
        long version = row.Version;
        return _audit.ProviderGrantTransactionAsync(
            async context =>
            {
                int updated = await context
                    .Set<ProviderGrantRecord>()
                    .Where(value =>
                        value.Id == id
                        && value.Version == version
                        && value.State == Pending
                        && value.NextAttemptUtcTicks == lease
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(value => value.Attempts, attempts)
                                .SetProperty(
                                    value => value.NextAttemptUtcTicks,
                                    next
                                ),
                        cancellationToken
                    );
                if (updated == 1)
                {
                    await _audit.AddProviderGrantAuditAsync(
                        context,
                        _authority,
                        row.SubjectKey,
                        EfStrongAuthenticationStore<TContext>.ProviderGrantRevocationFailed,
                        now,
                        cancellationToken
                    );
                    await context.SaveChangesAsync(cancellationToken);
                }
                return updated == 1;
            },
            cancellationToken
        );
    }

    // A no-op update of the row of one account and client locks it until the
    // commit, so concurrent writers of the row run one after the other and
    // each reads what the last one wrote instead of losing the version check
    // to it. A row that does not exist yet locks nothing: the loser of the
    // first insert goes round again and finds it. The lock is taken by
    // primary key, the order a delete by id takes its locks in, so a login
    // that meets the pruner or an erasure on SQL Server waits instead of
    // deadlocking.
    private async Task LockRowAsync(
        TContext context,
        string hash,
        string client,
        CancellationToken cancellationToken
    )
    {
        Guid? id = await context
            .Set<ProviderGrantRecord>()
            .Where(value =>
                value.Authority == _authority
                && value.AccountHash == hash
                && value.OAuthClientId == client
            )
            .Select(value => (Guid?)value.Id)
            .SingleOrDefaultAsync(cancellationToken);
        if (id is not { } key)
        {
            return;
        }
        await context
            .Set<ProviderGrantRecord>()
            .Where(value => value.Id == key)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(
                        value => value.Version,
                        value => value.Version
                    ),
                cancellationToken
            );
    }

    // The Stored audit row of a write, saved with it.
    private async Task Stored(
        TContext context,
        string? subjectKey,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        await _audit.AddProviderGrantAuditAsync(
            context,
            _authority,
            subjectKey,
            EfStrongAuthenticationStore<TContext>.ProviderGrantStored,
            now,
            cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
    }

    // 1 minute doubling to 6 hours: the delay after the attempts-th failure.
    private static TimeSpan Backoff(int attempts)
    {
        double factor = Math.Pow(2, Math.Min(attempts - 1, 16));
        return TimeSpan.FromTicks(
            (long)Math.Min(FirstBackoff.Ticks * factor, MaximumBackoff.Ticks)
        );
    }

    private string Protect(ProviderAccountKey account, string token) =>
        _secrets.Protect(
            Scope(account.ProviderId),
            JsonSerializer.Serialize(
                new Payload
                {
                    Version = PayloadVersion,
                    Issuer = account.Issuer,
                    Subject = account.Subject,
                    Token = token,
                    Namespace = account.ExternalAccount,
                }
            )
        );

    // Null for anything that cannot be read back as this row's own grant: a
    // lost or other key, a tampered payload, or a payload whose account is not
    // the one the row's hash and provider id name. lost is false when the key
    // or the key store failed in a way that can pass.
    private Payload? Read(
        ProviderGrantRecord row,
        byte[]? hashKey,
        out bool lost
    )
    {
        lost = false;
        if (hashKey is null)
        {
            return null;
        }
        string value;
        try
        {
            value = _secrets.Unprotect(
                Scope(row.ProviderId),
                row.ProtectedPayload
            );
        }
#pragma warning disable CA1031 // Any failure to read is an unreadable row, never an exception to the caller.
        catch (Exception error)
#pragma warning restore CA1031
        {
            lost = KeyLost(error);
            return null;
        }
        lost = true;
        try
        {
            Payload? payload = JsonSerializer.Deserialize<Payload>(value);
            if (
                payload is not { Version: PayloadVersion }
                || !ValidToken(payload.Token)
                || string.IsNullOrEmpty(payload.Issuer)
                || string.IsNullOrEmpty(payload.Subject)
                || row.AccountHash
                    != AccountHash(hashKey, Account(row, payload))
                || payload.Namespace is { } space
                    && space.LinkProviderId != row.ProviderId
                || row.TokenType
                    is not (
                        (int)ProviderTokenType.RefreshToken
                        or (int)ProviderTokenType.AccessToken
                    )
            )
            {
                return null;
            }
            lost = false;
            return payload;
        }
#pragma warning disable CA1031 // Any failure to read is an unreadable row, never an exception to the caller.
        catch (Exception)
#pragma warning restore CA1031
        {
            return null;
        }
    }

    // Data Protection reports every failure as cryptographic, with the cause
    // inside. A cause of another kind can pass: a store that does not answer,
    // a full connection pool, a key ring that has no keys yet.
    private static bool KeyLost(Exception error)
    {
        for (Exception? cause = error; cause is not null; )
        {
            if (cause is not (CryptographicException or FormatException))
            {
                return false;
            }
            cause = cause.InnerException;
        }
        return true;
    }

    private SecretProtectionScope Scope(string providerId) =>
        new(_authority, ["tasselli", "provider-grant", providerId]);

    private static ProviderAccountKey Account(
        ProviderGrantRecord row,
        Payload payload
    ) =>
        new(row.ProviderId, payload.Issuer, payload.Subject)
        {
            ExternalAccount = payload.Namespace,
        };

    // Lowercase hex HMAC-SHA256 of the provider id, issuer and subject.
    private static string AccountHash(byte[] key, ProviderAccountKey account) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                key,
                Encoding.UTF8.GetBytes(
                    account.ProviderId
                        + "\0"
                        + account.Issuer
                        + "\0"
                        + account.Subject
                )
            )
        );

    // The account hash key for a lookup: made by the first node that needs
    // it. Throws when the stored key cannot be read, or its row is missing
    // while grants are left, so nothing is written under a key that would
    // orphan the existing rows.
    private async Task<byte[]> HashKeyAsync(
        CancellationToken cancellationToken
    ) =>
        await LoadHashKeyAsync(true, cancellationToken)
        ?? throw KeyUnreadableError();

    private static InvalidOperationException KeyUnreadableError() =>
        new(
            "The provider grant account hash key cannot be read; check the data protection key ring, or restore a missing key row from a backup."
        );

    // The cached key, else the key row's, else (create) a new one. Two nodes
    // that create at once meet on the unique index and read the winner's.
    // Null when there is no key row and create is false, when the key row
    // cannot be unwrapped, or when it is missing while grants are left; a key
    // that cannot be read is never replaced.
    private async Task<byte[]?> LoadHashKeyAsync(
        bool create,
        CancellationToken cancellationToken
    )
    {
        if (Volatile.Read(ref _hashKey) is { } cached)
        {
            return cached;
        }
        for (int attempt = 0; ; attempt++)
        {
            await using TContext context = await _factory.CreateDbContextAsync(
                cancellationToken
            );
            // Read before the key row: a grant is written only after its key
            // row committed, so grants seen here with no key row after mean
            // the key row was lost, never that another node is making it.
            bool granted =
                create
                && await context
                    .Set<ProviderGrantRecord>()
                    .AnyAsync(
                        row =>
                            row.Authority == _authority && row.State != KeyRow,
                        cancellationToken
                    );
            string? wrapped = await context
                .Set<ProviderGrantRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.Authority == _authority
                    && row.AccountHash == KeyHash
                    && row.OAuthClientId == KeyClient
                )
                .Select(row => row.ProtectedPayload)
                .SingleOrDefaultAsync(cancellationToken);
            if (wrapped is null)
            {
                if (!create || granted)
                {
                    return null;
                }
                byte[] fresh = RandomNumberGenerator.GetBytes(KeyBytes);
                context.Add(
                    new ProviderGrantRecord
                    {
                        Id = Guid.NewGuid(),
                        Authority = _authority,
                        AccountHash = KeyHash,
                        ProviderId = KeyClient,
                        OAuthClientId = KeyClient,
                        State = KeyRow,
                        ProtectedPayload = _secrets.Protect(
                            KeyScope(),
                            Convert.ToBase64String(fresh)
                        ),
                    }
                );
                try
                {
                    await context.SaveChangesAsync(cancellationToken);
                    Volatile.Write(ref _hashKey, fresh);
                    return fresh;
                }
                catch (DbUpdateException) when (attempt < 4)
                {
                    continue;
                }
            }
            byte[] key;
            try
            {
                key = Convert.FromBase64String(
                    _secrets.Unprotect(KeyScope(), wrapped)
                );
            }
#pragma warning disable CA1031 // A key that cannot be read is no key; the caller decides.
            catch (Exception)
#pragma warning restore CA1031
            {
                return null;
            }
            if (key.Length != KeyBytes)
            {
                return null;
            }
            // Wrapped again once per process with the protector's current
            // key, so the key row follows key rotation as the payloads do at
            // each login. Conditional on the value read, so two nodes never
            // overwrite a newer wrap.
            string rewrapped = _secrets.Protect(
                KeyScope(),
                Convert.ToBase64String(key)
            );
            if (rewrapped != wrapped)
            {
                await context
                    .Set<ProviderGrantRecord>()
                    .Where(row =>
                        row.Authority == _authority
                        && row.AccountHash == KeyHash
                        && row.OAuthClientId == KeyClient
                        && row.ProtectedPayload == wrapped
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.ProtectedPayload,
                                rewrapped
                            ),
                        cancellationToken
                    );
            }
            Volatile.Write(ref _hashKey, key);
            return key;
        }
    }

    // Any row of the authority, the key row or a grant.
    private async Task<bool> AnyRowAsync(CancellationToken cancellationToken)
    {
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Set<ProviderGrantRecord>()
            .AnyAsync(row => row.Authority == _authority, cancellationToken);
    }

    private SecretProtectionScope KeyScope() =>
        new(_authority, ["tasselli", "provider-grant-key"]);

    private static bool ValidToken(string? token) =>
        !string.IsNullOrEmpty(token)
        && token.Length <= MaximumText
        && !token.Any(char.IsControl);

    private static bool ValidAccount(
        ProviderAccountKey account,
        string client
    ) =>
        !string.IsNullOrWhiteSpace(account.ProviderId)
        && account.ProviderId.Length <= 128
        && !string.IsNullOrEmpty(account.Issuer)
        && account.Issuer.Length <= MaximumText
        && !string.IsNullOrEmpty(account.Subject)
        && account.Subject.Length <= MaximumText
        && !string.IsNullOrWhiteSpace(client)
        && client.Length <= 256
        && !client.Any(char.IsControl);

    // The tokens of an unbound Link are never stored; the count is every
    // refusal, the log line once per provider and hour.
    private void RefuseUnboundLink(string providerId)
    {
        ProviderGrantTelemetry.UnboundLink.Add(1);
        if (FirstInWindow("unbound-link " + providerId))
        {
            _logger.LogWarning(
                "A Link of provider {ProviderId} named no subject, so its provider token was not stored; call ProviderTokenSubject.Set in the Link completion.",
                providerId
            );
        }
    }

    // True for the first call with this key in each LogWindow, so a line
    // that every pass or row would repeat is written once an hour.
    private bool FirstInWindow(string key)
    {
        DateTimeOffset now = _time.GetUtcNow();
        bool first = false;
        // AddOrUpdate may run a factory more than once under contention:
        // only the last run decides.
        _logged.AddOrUpdate(
            key,
            _ =>
            {
                first = true;
                return now;
            },
            (_, previous) =>
            {
                first = false;
                if (now - previous >= LogWindow || now < previous)
                {
                    first = true;
                    return now;
                }
                return previous;
            }
        );
        return first;
    }

    // A grant passed from one local subject to another: the new owner's
    // Stored audit row records it; the earlier owner has no code of its own,
    // so the log says that it happened, with no subject.
    private void Moved(string providerId, int rows)
    {
        if (_logger.IsEnabled(LogLevel.Information))
        {
            _logger.LogInformation(
                "{Rows} provider grant row(s) of {ProviderId} passed from an earlier local subject to another one.",
                rows,
                providerId
            );
        }
    }

    private void Outcome(
        string providerId,
        ProviderTokenRevocationResult result
    )
    {
        if (
            result.Outcome
            is ProviderTokenRevocationOutcome.Rejected
                or ProviderTokenRevocationOutcome.Unavailable
        )
        {
            _logger.LogWarning(
                "A provider grant revocation of {ProviderId} ended {Outcome}.",
                providerId,
                result.Outcome
            );
        }
    }

    // Once per provider and hour: a lost key ring makes every row of the
    // provider unreadable.
    private void Unreadable(string providerId)
    {
        if (FirstInWindow("unreadable " + providerId))
        {
            _logger.LogError(
                "A provider grant row of {ProviderId} cannot be read, so it is kept; check the data protection key ring.",
                providerId
            );
        }
    }

    // Once an hour: every pruner pass and erasure meets the same key.
    private void KeyUnreadable()
    {
        if (FirstInWindow("key"))
        {
            _logger.LogError(
                "The provider grant account hash key cannot be read, so no grant was revoked or deleted; check the data protection key ring, or restore a missing key row from a backup."
            );
        }
    }

    private void Abandoned(
        string reason,
        ProviderGrantRecord row,
        DateTimeOffset now
    )
    {
        _logger.LogWarning(
            "A provider grant of {ProviderId} was deleted without a revocation ({Reason}).",
            row.ProviderId,
            reason
        );
        Signal(reason, row.ProviderId, row.SubjectKey, now);
    }

    // The abandoned signal, written when a writer is registered. The detail
    // is the provider id and a reason code, never a client, token or subject.
    private void Signal(
        string reason,
        string providerId,
        string? subjectKey,
        DateTimeOffset now
    )
    {
        try
        {
            _signals()
                ?.TryWrite(
                    new SecuritySignal(
                        Guid.NewGuid(),
                        SecurityRules.ProviderTokenAbandoned,
                        SecuritySeverity.Medium,
                        now
                    )
                    {
                        SubjectKey = subjectKey,
                        Detail = "provider=" + providerId + " reason=" + reason,
                    }
                );
        }
#pragma warning disable CA1031 // A broken writer never stops the store; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }

    // The protected payload: what revocation needs and no clear text of the
    // provider account. Redacted in text.
    private sealed class Payload
    {
        public int Version { get; set; }
        public string Issuer { get; set; } = "";
        public string Subject { get; set; } = "";
        public string Token { get; set; } = "";
        public ExternalAccountNamespace? Namespace { get; set; }

        public override string ToString() => "[provider grant payload]";
    }
}
