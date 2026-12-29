using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Infrastructure.Consents;

// What the public store of a feature does. Every write asks for the version
// that was read, which no other consent of the connection ever has.
internal sealed class ConsentStore<TGrant, TRevocation>(
    ConsentStorage<TGrant, TRevocation> storage,
    ConsentDatabases<TGrant, TRevocation> databases,
    IServiceScopeFactory scopes
)
    where TGrant : ConsentGrantRecord, new()
    where TRevocation : ConsentRevocationRecord, new()
{
    public async Task<TGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connectionId);
        ConsentDatabase database = await databases.FindAsync(
            databaseIndex,
            cancellationToken
        );
        string key = ConsentKeys.OfConnection(connectionId);
        await using DbContext context = await database.Open(cancellationToken);
        return await context
            .Set<TGrant>()
            .AsNoTracking()
            .SingleOrDefaultAsync(row => row.KeyHash == key, cancellationToken);
    }

    public async Task<bool> TryRenewAsync(
        IConsentGrant grant,
        string protectedPayload,
        DateTimeOffset renewedAt,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        if (
            string.IsNullOrEmpty(protectedPayload)
            || protectedPayload.Length > ConsentGrants.MaximumPayloadLength
        )
        {
            throw new ArgumentException(
                $"Invalid {storage.Names.Word} grant payload.",
                nameof(protectedPayload)
            );
        }
        ConsentDatabase database = await databases.FindAsync(
            grant.DatabaseIndex,
            cancellationToken
        );
        string key = ConsentKeys.OfConnection(grant.ConnectionId);
        long version = grant.Version;
        long renewed = renewedAt.UtcTicks;
        return await database.TransactAsync(
            async (context, again) =>
            {
                DbSet<TGrant> rows = context.Set<TGrant>();
                return await rows.Where(row =>
                            row.KeyHash == key
                            && row.Version == version
                            && row.EndedUtcTicks == null
                        )
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(
                                        row => row.ProtectedPayload,
                                        protectedPayload
                                    )
                                    .SetProperty(
                                        row => row.RenewedUtcTicks,
                                        renewed
                                    )
                                    .SetProperty(
                                        row => row.Version,
                                        version + 1
                                    ),
                            cancellationToken
                        ) == 1
                    || again
                        && await rows.AnyAsync(
                            row =>
                                row.KeyHash == key
                                && row.Version == version + 1
                                && row.RenewedUtcTicks == renewed
                                && row.ProtectedPayload == protectedPayload,
                            cancellationToken
                        );
            },
            cancellationToken
        );
    }

    public async Task<bool> TryEndAsync(
        IConsentGrant grant,
        DateTimeOffset endedAt,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        string key = ConsentKeys.OfConnection(grant.ConnectionId);
        long version = grant.Version;
        long ended = endedAt.UtcTicks;
        return await databases.RunAsync(
            grant.DatabaseIndex,
            (database, token) =>
                database.TransactAsync(
                    async (context, again) =>
                    {
                        DbSet<TGrant> rows = context.Set<TGrant>();
                        if (
                            await rows.Where(row =>
                                    row.KeyHash == key
                                    && row.Version == version
                                    && row.EndedUtcTicks == null
                                )
                                .ExecuteUpdateAsync(
                                    update =>
                                        update
                                            .SetProperty(
                                                row => row.EndedUtcTicks,
                                                ended
                                            )
                                            .SetProperty(
                                                row => row.Version,
                                                version + 1
                                            ),
                                    token
                                ) != 1
                        )
                        {
                            return again
                                && await rows.AnyAsync(
                                    row =>
                                        row.KeyHash == key
                                        && row.Version == version + 1
                                        && row.EndedUtcTicks == ended,
                                    token
                                );
                        }
                        await storage.ReportAsync(
                            scopes,
                            new(
                                grant.ConnectionId,
                                grant.DatabaseIndex,
                                grant.ProviderId,
                                ConsentOutcome.Ended
                            ),
                            context,
                            token
                        );
                        return true;
                    },
                    token
                ),
            cancellationToken
        );
    }

    public override string ToString() => "[consent store]";
}
