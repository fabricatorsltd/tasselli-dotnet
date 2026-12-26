using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;

namespace Tasselli.Infrastructure.Security;

// Revokes again the API keys the history names. A key the database does not
// have was created after the restore point, and is counted. A copy reads no
// history and so changes nothing.
internal sealed class ApiKeyRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    TimeProvider clock
) : IRecoveryStep, IRecoveryTables
{
    public string Name => "tasselli.api-keys";

    public RecoveryStage Stage => RecoveryStage.Access;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(ApiKeyRecord)) is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
            context
                .Model.FindEntityType(typeof(ApiKeyRecord))
                ?.GetSchemaQualifiedTableName()
                is { } table
            ? [table]
            : [];
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        HashSet<string> named = new(StringComparer.Ordinal);
        await foreach (
            RecoveryEvent item in context.HistoryAsync(cancellationToken)
        )
        {
            if (item is ApiKeyRevoked revocation)
            {
                named.Add(revocation.KeyId);
            }
        }
        await using DbContext database = await open(cancellationToken);
        long revoked = 0;
        long unknown = 0;
        foreach (string[] ids in named.Chunk(RecoveryWork.PageSize))
        {
            await context.ContinueAsync(cancellationToken);
            List<ApiKeyRecord> keys = await database
                .Set<ApiKeyRecord>()
                .Where(key => ids.Contains(key.Id))
                .ToListAsync(cancellationToken);
            unknown += ids.Length - keys.Count;
            DateTimeOffset now = clock.GetUtcNow();
            foreach (ApiKeyRecord key in keys)
            {
                if (key.RevokedUtc is not null)
                {
                    continue;
                }
                revoked++;
                if (context.Request.Apply)
                {
                    // Revoke refuses an instant before the creation.
                    key.Revoke(key.CreatedUtc > now ? key.CreatedUtc : now);
                }
            }
            if (context.Request.Apply)
            {
                await database.SaveChangesAsync(cancellationToken);
            }
            database.ChangeTracker.Clear();
        }
        return RecoveryWork.Result(
            context,
            ("revoked", revoked),
            ("unknown", unknown)
        );
    }
}
