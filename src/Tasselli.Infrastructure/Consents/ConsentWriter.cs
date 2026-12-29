using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Consents;

// What the public writer of a feature does: tracks its changes in the context of
// the host and never saves.
internal sealed class ConsentWriter<TGrant, TRevocation>(
    ConsentStorage<TGrant, TRevocation> storage,
    ConsentDatabases<TGrant, TRevocation> databases,
    ConsentKey<TGrant, TRevocation> keys,
    ISecretProtector protector,
    IServiceScopeFactory scopes,
    TimeProvider clock
)
    where TGrant : ConsentGrantRecord, new()
    where TRevocation : ConsentRevocationRecord, new()
{
    // The caller has checked the grant, and that its subject key is that of the
    // person: the erasure finds the consent by it. startedAt is when the flow
    // began, and apply writes the columns of the feature.
    public async Task SaveAsync(
        IConsentGrant grant,
        ProviderAccountKey owner,
        DateTimeOffset startedAt,
        Action<TGrant> apply,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        short? index = await databases.IndexOfAsync(context, cancellationToken);
        if (grant.DatabaseIndex != index)
        {
            throw new InvalidOperationException(
                "The consent belongs to another database than the context. With a tenant database router, name its index in the request."
            );
        }
        byte[] key = await keys.FindAsync(context, index, cancellationToken)
            ?? await keys.CreateAsync(
                await databases.FindAsync(index, cancellationToken),
                cancellationToken
            );
        string account = ConsentKeys.OfAccount(key, owner);
        TGrant? row = await RowAsync(
            context,
            grant.ConnectionId,
            cancellationToken
        );
        // The flow has compared them already. Two flows for one connection can
        // both find it without a consent, though, and the token of the first
        // would be lost here without a revocation.
        if (
            row?.AccountHash is { } known
            && known != account
            && context.Entry(row).State != EntityState.Deleted
        )
        {
            throw new InvalidOperationException(
                $"The {storage.Names.Word} has a consent of another account; disconnect it first."
            );
        }
        if (
            row?.ProtectedPayload is { } stored
            && context.Entry(row).State != EntityState.Deleted
            && !IsSameTarget(stored, grant)
        )
        {
            throw new InvalidOperationException(
                $"The connection has a consent for another {storage.Names.Word}, or one that cannot be read; disconnect it first."
            );
        }
        // Microsoft revokes nothing, so its rows are left to the pass.
        if (!ConsentRevocations.IsMicrosoft(owner))
        {
            await TakeBackAsync(
                context,
                account,
                startedAt.UtcTicks,
                cancellationToken
            );
        }
        // Above the stored version also when a renewal raised it since the
        // flow read it.
        long version = Math.Max(grant.Version, (row?.Version ?? 0) + 1);
        row ??= new()
        {
            KeyHash = ConsentKeys.OfConnection(grant.ConnectionId),
            ConnectionId = grant.ConnectionId,
        };
        row.Version = version;
        row.ProviderId = grant.ProviderId;
        row.AccountHash = account;
        row.SubjectKey = grant.SubjectKey;
        row.RenewedUtcTicks = grant.RenewedAt.UtcTicks;
        row.EndedUtcTicks = null;
        row.ProtectedPayload = grant.ProtectedPayload;
        apply(row);
        EntityEntry<TGrant> entry = context.Entry(row);
        // A disconnect in the same context left it deleted. The state is set
        // by hand for a host that turned the detection of changes off.
        entry.State = entry.State is EntityState.Detached or EntityState.Added
            ? EntityState.Added
            : EntityState.Modified;
    }

    public async Task<bool> DisconnectAsync(
        string connectionId,
        DbContext context,
        bool revokeAtProvider,
        ILogger logger,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connectionId);
        ArgumentNullException.ThrowIfNull(context);
        short? index = await databases.IndexOfAsync(context, cancellationToken);
        TGrant? row = await RowAsync(context, connectionId, cancellationToken);
        if (row is null || context.Entry(row).State == EntityState.Deleted)
        {
            return false;
        }
        bool unreadable = false;
        TRevocation? waiting = revokeAtProvider
            ? ConsentRevocations.Create(
                storage,
                protector,
                row,
                index,
                clock.GetUtcNow(),
                out unreadable
            )
            : null;
        if (unreadable)
        {
            // First, so that a throw leaves the consent in the context.
            await storage.ReportAsync(
                scopes,
                new(
                    row.ConnectionId,
                    index,
                    row.ProviderId,
                    ConsentOutcome.RevocationAbandoned
                ),
                context,
                cancellationToken
            );
            storage.Log.Unreadable(logger, row.ProviderId);
        }
        context.Remove(row);
        if (waiting is not null)
        {
            context.Add(waiting);
        }
        return true;
    }

    public override string ToString() => "[consent writer]";

    // The account is the same, but it can open more than one thing.
    private bool IsSameTarget(string stored, IConsentGrant grant)
    {
        SecretProtectionScope seal = storage.Seal.Grant(
            grant.ConnectionId,
            grant.DatabaseIndex
        );
        return storage.Seal.Open(protector, seal, stored) is { } before
            && storage.Seal.Open(protector, seal, grant.ProtectedPayload!)
                is { } after
            && before.IsSameTarget(after);
    }

    // The waiting revocations of the account would end the new consent. Each
    // of them is written here, so one that a node claims before the host saves
    // has another version and fails the save. A revocation written after this
    // read waits longer than any flow lasts, and the pass then finds the
    // consent.
    private async Task TakeBackAsync(
        DbContext context,
        string account,
        long started,
        CancellationToken cancellationToken
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        List<TRevocation> rows = await context
            .Set<TRevocation>()
            .AsTracking()
            .Where(row => row.AccountHash == account)
            .ToListAsync(cancellationToken);
        if (
            rows.Any(row =>
                row.ClaimedUntilUtcTicks > now
                || ConsentRevocations.CalledAt(row) >= started
            )
        )
        {
            throw storage.Conflict();
        }
        foreach (
            TRevocation row in rows.Where(row => row.FinishedUtcTicks is null)
        )
        {
            if (ConsentRevocations.CalledAt(row) is not { } called)
            {
                context.Remove(row);
                continue;
            }
            // A flow begun before that call must still find it.
            row.LastCallUtcTicks = called;
            row.ClaimedUntilUtcTicks = null;
            row.FinishedUtcTicks = now;
            row.SubjectKey = null;
            row.ProtectedPayload = null;
            row.Version++;
            context.Entry(row).State = EntityState.Modified;
        }
    }

    private static async Task<TGrant?> RowAsync(
        DbContext context,
        string connectionId,
        CancellationToken cancellationToken
    )
    {
        string key = ConsentKeys.OfConnection(connectionId);
        // One that the host added and did not save yet is in no database.
        return context
            .ChangeTracker.Entries<TGrant>()
            .FirstOrDefault(entry => entry.Entity.KeyHash == key)
            ?.Entity
            ?? await context
                .Set<TGrant>()
                .AsTracking()
                .SingleOrDefaultAsync(
                    row => row.KeyHash == key,
                    cancellationToken
                );
    }
}

internal static class ConsentRevocations
{
    // Longer than a flow: 10 minutes for its state and 5 for the cookie of the
    // finish.
    internal static readonly TimeSpan Wait = TimeSpan.FromMinutes(15);
    private const string Microsoft = "https://login.microsoftonline.com/";

    // The revocation of a grant, tracked by nobody: the seal is opened and
    // closed again for the id of the new row. Null when there is no token to
    // revoke, or when it can never be read, which the caller then tells. An
    // outage of the protector throws.
    internal static TRevocation? Create<TGrant, TRevocation>(
        ConsentStorage<TGrant, TRevocation> storage,
        ISecretProtector protector,
        TGrant row,
        short? database,
        DateTimeOffset now,
        out bool unreadable,
        bool keysLost = false
    )
        where TGrant : ConsentGrantRecord, new()
        where TRevocation : ConsentRevocationRecord, new()
    {
        unreadable = false;
        if (row.ProtectedPayload is not { } payload)
        {
            return null;
        }
        if (
            storage.Seal.Open(
                protector,
                storage.Seal.Grant(row.ConnectionId, database),
                payload,
                keysLost
            )
            is not { } secret
        )
        {
            unreadable = true;
            return null;
        }
        var id = Guid.NewGuid();
        return new()
        {
            Id = id,
            ConnectionId = row.ConnectionId,
            ProviderId = row.ProviderId,
            AccountHash = row.AccountHash,
            SubjectKey = row.SubjectKey,
            CreatedUtcTicks = now.UtcTicks,
            NextAttemptUtcTicks = (
                IsMicrosoft(secret.Account) ? now : now + Wait
            ).UtcTicks,
            Version = 1,
            ProtectedPayload = storage.Seal.Protect(
                protector,
                storage.Seal.Revocation(id, database),
                secret
            ),
        };
    }

    // The last moment a call for this row can have reached the provider: the
    // end of the claim of a node that died counts as one. Null before any.
    internal static long? CalledAt(ConsentRevocationRecord row) =>
        row.ClaimedUntilUtcTicks is { } claimed
            ? Math.Max(claimed, row.LastCallUtcTicks ?? 0)
            : row.LastCallUtcTicks;

    internal static bool IsMicrosoft(ProviderAccountKey account) =>
        account.Issuer.StartsWith(Microsoft, StringComparison.Ordinal);
}
