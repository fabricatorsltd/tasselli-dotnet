using System.Collections.Immutable;
using System.Security.Cryptography;
using Fabricators.Application.Security.Detection;
using Fabricators.Detection.Crypto;
using Fabricators.Detection.Drill;
using Microsoft.EntityFrameworkCore;

namespace Fabricators.Detection.EntityFrameworkCore;

// What the drill needs of the detection tables (design 9): the deliveries of
// a run with the rule of each alert (the rule lives only inside the sealed
// body, so the rows are unsealed here), and deletion of the signals, markers
// and deliveries a run left, by DrillRunId. Stale rows of any run go by their
// clear bucket, so the janitor never needs a key. Only rows that carry a
// DrillRunId are ever touched, so a real row is never deleted.
internal sealed class EfDrillStore<TContext>(
    IDbContextFactory<TContext> factory,
    IDetectionCrypto crypto,
    IAlertPlaintextCodec alertCodec
) : IDrillStore
    where TContext : DbContext
{
    public async Task<ImmutableArray<DrillDelivery>> ListDeliveriesAsync(
        Guid runId,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        List<SecurityAlertDeliveryRecord> rows = await context
            .Set<SecurityAlertDeliveryRecord>()
            .AsNoTracking()
            .Where(row => row.DrillRunId == runId)
            .ToListAsync(cancellationToken);
        ImmutableArray<DrillDelivery>.Builder found =
            ImmutableArray.CreateBuilder<DrillDelivery>(rows.Count);
        foreach (SecurityAlertDeliveryRecord row in rows)
        {
            byte[]? body = null;
            try
            {
                body = crypto.Unseal(
                    DetectionTableNames.Deliveries,
                    row.Id,
                    row.Sealed
                );
                SecurityAlert alert = alertCodec.Decode(body);
                found.Add(
                    new DrillDelivery(
                        row.AlertId,
                        alert.Rule,
                        row.Sink,
                        row.State,
                        alert.Update
                    )
                );
            }
            catch (CryptographicException)
            {
                // A row that does not open is not one of ours to judge.
            }
            finally
            {
                if (body is not null)
                {
                    CryptographicOperations.ZeroMemory(body);
                }
            }
        }
        return found.ToImmutable();
    }

    public async Task<int> DeleteRunAsync(
        Guid runId,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int deleted = await context
            .Set<SecurityAlertDeliveryRecord>()
            .Where(row => row.DrillRunId == runId)
            .ExecuteDeleteAsync(cancellationToken);
        deleted += await context
            .Set<SecurityAlertMarkerRecord>()
            .Where(row => row.DrillRunId == runId)
            .ExecuteDeleteAsync(cancellationToken);
        deleted += await context
            .Set<SecuritySignalRecord>()
            .Where(row => row.DrillRunId == runId)
            .ExecuteDeleteAsync(cancellationToken);
        return deleted;
    }

    public async Task<int> DeleteStaleAsync(
        DateTimeOffset olderThan,
        CancellationToken cancellationToken
    )
    {
        long bucket = crypto.Bucket(olderThan);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int deleted = await context
            .Set<SecurityAlertDeliveryRecord>()
            .Where(row => row.DrillRunId != null && row.CreatedBucket < bucket)
            .ExecuteDeleteAsync(cancellationToken);
        deleted += await context
            .Set<SecurityAlertMarkerRecord>()
            .Where(row =>
                row.DrillRunId != null && row.WindowEndBucket < bucket
            )
            .ExecuteDeleteAsync(cancellationToken);
        deleted += await context
            .Set<SecuritySignalRecord>()
            .Where(row => row.DrillRunId != null && row.HourBucket < bucket)
            .ExecuteDeleteAsync(cancellationToken);
        return deleted;
    }

    public override string ToString() => "[drill store]";
}
