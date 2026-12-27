using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Idempotency;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Idempotency;

// The store of the Idempotency-Key filter, in the database of the tenant the
// request runs in, or in the account database outside a tenant. It opens a
// context for each statement and never joins the transaction of the handler:
// a claim has to be seen by the other nodes at once. The insert race is
// decided by the primary key; the rest are conditional statements keyed by
// the key hash and the lease token.
internal sealed class EfIdempotencyStore(
    ITenantDatabaseRouter router,
    IBinarySecretProtector protector,
    TimeProvider clock,
    ILogger<EfIdempotencyStore> logger
) : IIdempotencyStore
{
    internal static readonly TimeSpan StaleLease = TimeSpan.FromDays(1);

    private const int ClaimAttempts = 4;
    private const int Page = 1000;

    public async Task<IdempotencyClaim> ClaimAsync(
        IdempotencyRequest request,
        TimeSpan lease,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(
            lease,
            TimeSpan.Zero
        );
        TenantDatabase database = await DatabaseAsync(
            request,
            cancellationToken
        );
        string hash = request.KeyHash;
        var token = Guid.NewGuid();
        for (int attempt = 0; attempt < ClaimAttempts; attempt++)
        {
            long now = clock.GetUtcNow().UtcTicks;
            IdempotencyRecord? row;
            await using (
                DbContext context = await OpenAsync(database, cancellationToken)
            )
            {
                row = await context
                    .Set<IdempotencyRecord>()
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        item => item.KeyHash == hash,
                        cancellationToken
                    );
            }
            if (row is null)
            {
                if (
                    await InsertAsync(
                        database,
                        request,
                        token,
                        now,
                        now + lease.Ticks,
                        cancellationToken
                    )
                )
                {
                    return Claimed(token);
                }
                continue;
            }
            // A write of this call whose answer was lost.
            if (row.LeaseToken == token)
            {
                return Claimed(token);
            }
            if (row.ExpiresUtcTicks > now)
            {
                if (row.Fingerprint != request.Fingerprint)
                {
                    return new(IdempotencyOutcome.Mismatch);
                }
                if (row.State == IdempotencyState.Completed)
                {
                    return new(IdempotencyOutcome.Completed)
                    {
                        Response = Unprotect(row),
                    };
                }
                if (row.LeaseExpiresUtcTicks > now)
                {
                    return new(IdempotencyOutcome.InProgress);
                }
            }
            if (
                await TakeOverAsync(
                    database,
                    request,
                    row,
                    token,
                    now,
                    now + lease.Ticks,
                    cancellationToken
                )
            )
            {
                return Claimed(token);
            }
        }
        throw new InvalidOperationException(
            "The idempotency record changed under every claim attempt."
        );
    }

    public async Task CompleteAsync(
        IdempotencyRequest request,
        Guid leaseToken,
        byte[]? response,
        DateTimeOffset expires,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        string hash = request.KeyHash;
        long until = expires.UtcTicks;
        byte[]? stored = response is null ? null : Protect(hash, response);
        await using DbContext context = await OpenAsync(
            await DatabaseAsync(request, cancellationToken),
            cancellationToken
        );
        int changed = await context
            .Set<IdempotencyRecord>()
            .Where(item =>
                item.KeyHash == hash
                && item.LeaseToken == leaseToken
                && item.State == IdempotencyState.Processing
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            item => item.State,
                            IdempotencyState.Completed
                        )
                        .SetProperty(item => item.ProtectedResponse, stored)
                        .SetProperty(item => item.ExpiresUtcTicks, until),
                cancellationToken
            );
        if (changed == 0)
        {
            logger.LogWarning(
                "A keyed request of operation {Operation} ended without its record: a repeat took it over after its lease, or an erasure deleted it.",
                request.Operation
            );
        }
    }

    public async Task ReleaseAsync(
        IdempotencyRequest request,
        Guid leaseToken,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        string hash = request.KeyHash;
        await using DbContext context = await OpenAsync(
            await DatabaseAsync(request, cancellationToken),
            cancellationToken
        );
        await context
            .Set<IdempotencyRecord>()
            .Where(item =>
                item.KeyHash == hash
                && item.LeaseToken == leaseToken
                && item.State == IdempotencyState.Processing
            )
            .ExecuteDeleteAsync(cancellationToken);
    }

    // Deletes up to pages of 1,000 rows past their expiry; answers the number
    // deleted, and whether the last page was full, so more rows may wait.
    internal async Task<(int Deleted, bool More)> PurgeAsync(
        TenantDatabase database,
        int pages,
        CancellationToken cancellationToken
    )
    {
        int deleted = 0;
        for (int page = 0; page < pages; page++)
        {
            long now = clock.GetUtcNow().UtcTicks;
            await using DbContext context = await OpenAsync(
                database,
                cancellationToken
            );
            string[] hashes = await context
                .Set<IdempotencyRecord>()
                .AsNoTracking()
                .Where(item => item.ExpiresUtcTicks <= now)
                .OrderBy(item => item.ExpiresUtcTicks)
                .Select(item => item.KeyHash)
                .Take(Page)
                .ToArrayAsync(cancellationToken);
            if (hashes.Length == 0)
            {
                return (deleted, false);
            }
            // The expiry is repeated, so a row taken over in between stays.
            deleted += await context
                .Set<IdempotencyRecord>()
                .Where(item =>
                    hashes.Contains(item.KeyHash) && item.ExpiresUtcTicks <= now
                )
                .ExecuteDeleteAsync(cancellationToken);
            if (hashes.Length < Page)
            {
                return (deleted, false);
            }
        }
        return (deleted, true);
    }

    internal ValueTask<DbContext> OpenAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    ) =>
        router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );

    private static IdempotencyClaim Claimed(Guid token) =>
        new(IdempotencyOutcome.Claimed) { LeaseToken = token };

    // Bound to the row: a response copied to the row of another caller does
    // not open there.
    private static SecretProtectionScope Scope(string hash) =>
        new("tasselli", ["idempotency", "response", "v1", hash]);

    private async ValueTask<TenantDatabase> DatabaseAsync(
        IdempotencyRequest request,
        CancellationToken cancellationToken
    ) =>
        request.TenantId is not { } tenant
            ? router.AccountDatabase
            : await router.ForTenantAsync(tenant, cancellationToken)
                ?? throw new InvalidOperationException(
                    "The tenant database router does not know the tenant of the request."
                );

    // The operation is done: a response that cannot be protected is left out,
    // so that a repeat still does not run it again.
    private byte[]? Protect(string hash, byte[] response)
    {
        try
        {
            return protector.Protect(
                Scope(hash),
                response,
                IIdempotencyStore.MaximumResponseBytes
            );
        }
        catch (Exception error)
        {
            logger.LogError(
                "A response could not be protected for an Idempotency-Key: {ErrorType}. It is recorded without its response.",
                error.GetType().Name
            );
            return null;
        }
    }

    // A key ring that does not answer is not a lost one: it throws.
    private byte[]? Unprotect(IdempotencyRecord row)
    {
        if (row.ProtectedResponse is not { } stored)
        {
            return null;
        }
        try
        {
            return protector.Unprotect(
                Scope(row.KeyHash),
                stored,
                IIdempotencyStore.MaximumResponseBytes
            );
        }
        catch (CryptographicException error)
        {
            logger.LogWarning(
                "A recorded response cannot be read: {ErrorType}.",
                error.GetType().Name
            );
            return null;
        }
    }

    // False when another request inserted the same key first.
    private async Task<bool> InsertAsync(
        TenantDatabase database,
        IdempotencyRequest request,
        Guid token,
        long now,
        long leaseEnd,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
            database,
            cancellationToken
        );
        context
            .Set<IdempotencyRecord>()
            .Add(
                new IdempotencyRecord
                {
                    KeyHash = request.KeyHash,
                    Fingerprint = request.Fingerprint,
                    Operation = request.Operation,
                    TenantId = request.TenantId,
                    SubjectKey = request.SubjectKey,
                    State = IdempotencyState.Processing,
                    LeaseToken = token,
                    LeaseExpiresUtcTicks = leaseEnd,
                    CreatedUtcTicks = now,
                    ExpiresUtcTicks = leaseEnd + StaleLease.Ticks,
                }
            );
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateException)
        {
            // The primary key decided the race; the caller reads again.
            return false;
        }
    }

    // An ended lease or an ended window. The statement repeats what the read
    // found, so one of two racing claims wins.
    private async Task<bool> TakeOverAsync(
        TenantDatabase database,
        IdempotencyRequest request,
        IdempotencyRecord row,
        Guid token,
        long now,
        long leaseEnd,
        CancellationToken cancellationToken
    )
    {
        string hash = request.KeyHash;
        string fingerprint = request.Fingerprint;
        Guid previous = row.LeaseToken;
        IdempotencyState state = row.State;
        await using DbContext context = await OpenAsync(
            database,
            cancellationToken
        );
        int changed = await context
            .Set<IdempotencyRecord>()
            .Where(item =>
                item.KeyHash == hash
                && item.LeaseToken == previous
                && item.State == state
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            item => item.State,
                            IdempotencyState.Processing
                        )
                        .SetProperty(item => item.Fingerprint, fingerprint)
                        .SetProperty(item => item.LeaseToken, token)
                        .SetProperty(
                            item => item.LeaseExpiresUtcTicks,
                            leaseEnd
                        )
                        .SetProperty(item => item.CreatedUtcTicks, now)
                        .SetProperty(
                            item => item.ExpiresUtcTicks,
                            leaseEnd + StaleLease.Ticks
                        )
                        .SetProperty(
                            item => item.ProtectedResponse,
                            (byte[]?)null
                        ),
                cancellationToken
            );
        return changed == 1;
    }
}
