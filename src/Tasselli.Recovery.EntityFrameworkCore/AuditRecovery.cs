using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Recovery;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Recovery.EntityFrameworkCore;

// Writes the one event that explains why the chains lost their newest entries.
// Its values are plain, so a copy needs no key of production for it.
internal sealed class AuditRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    IServiceProvider services
) : IRecoveryStep, IRecoveryTables
{
    public const string EntityType = "tasselli.recovery";
    public const string Completed = "recovery.completed";

    public string Name => "tasselli.audit";

    public RecoveryStage Stage => RecoveryStage.Audit;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        if (services.GetService<IAuditTrail>() is null)
        {
            return false;
        }
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(AuditEntryRecord))
            is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
            context
                .Model.FindEntityType(typeof(AuditEntryRecord))
                ?.GetSchemaQualifiedTableName()
                is { } table
            ? [table]
            : [];
    }

    public async Task<DateTimeOffset?> NewestRowAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        // Nothing in the table is in the order of time across its chains, so
        // the newest entry is found by reading an index to its end.
        context.Database.SetCommandTimeout(
            RecoveryWork.ScanTimeout(
                context.Database.GetCommandTimeout(),
                context.Database.GetDbConnection()
            )
        );
        long? newest = await context
            .Set<AuditEntryRecord>()
            .MaxAsync(row => (long?)row.RecordedUtcTicks, cancellationToken);
        return newest is { } ticks ? new(ticks, TimeSpan.Zero) : null;
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        if (!context.Request.Apply)
        {
            return RecoveryWork.Result(context, ("written", 1));
        }
        await context.ContinueAsync(cancellationToken);
        await using DbContext database = await open(cancellationToken);
        long written = await database
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(
                token => WriteAsync(database, context, token),
                cancellationToken
            );
        return RecoveryWork.Result(context, ("written", written));
    }

    private async Task<long> WriteAsync(
        DbContext database,
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        database.ChangeTracker.Clear();
        string key = context.RunId.ToString("D");
        var draft = new AuditEntryDraft(AuditAction.Created, EntityType, key)
        {
            Changes =
            [
                Value("restorePoint", context.Request.RestorePoint),
                Value("stoppedAt", context.Request.StoppedAt!.Value),
                new(
                    "purpose",
                    null,
                    JsonSerializer.SerializeToElement(
                        JsonNamingPolicy.CamelCase.ConvertName(
                            context.Request.Purpose.ToString()
                        )
                    ),
                    AuditFieldCapture.Plain
                ),
            ],
            Reason = new AuditReason(Completed),
        };
        // Not a user: a command has no selected company to match.
        using (
            services
                .GetRequiredService<IAuditScope>()
                .RunAs(new(context.Request.ActorKey, AuditActorKind.Service))
        )
        {
            await services
                .GetRequiredService<IAuditTrail>()
                .AppendAsync(database, draft, cancellationToken);
        }
        // None when the host switched the capture off.
        AuditEntryRecord? entry = database
            .ChangeTracker.Entries<AuditEntryRecord>()
            .SingleOrDefault()
            ?.Entity;
        // A run that stopped right after the save has its event already.
        if (
            entry is null
            || await database
                .Set<AuditEntryRecord>()
                .AnyAsync(
                    row =>
                        row.ChainId == entry.ChainId
                        && row.EntityType == EntityType
                        && row.EntityKey == key,
                    cancellationToken
                )
        )
        {
            return 0;
        }
        await database.SaveChangesAsync(cancellationToken);
        return 1;
    }

    private static AuditFieldChange Value(string name, DateTimeOffset value) =>
        new(
            name,
            null,
            JsonSerializer.SerializeToElement(value.ToUniversalTime()),
            AuditFieldCapture.Plain
        );
}
