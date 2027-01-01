using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;

namespace Tasselli.Push.EntityFrameworkCore;

internal sealed class EfPushPhones(
    PushPhoneSeal seal,
    IOptions<PushPhoneOptions> options,
    TimeProvider clock
) : IPushPhones
{
    // The phones one delete of ForgetAsync takes at most.
    internal int BatchSize { get; init; } = 500;

    public string Add(DbContext context, string app, PushTarget target)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentException.ThrowIfNullOrWhiteSpace(app);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            app.Length,
            PushPhoneConfiguration.AppLength,
            nameof(app)
        );
        ArgumentNullException.ThrowIfNull(target);
        string id = PushPhoneSeal.NewId();
        context.Add(
            new PushPhoneRecord
            {
                Id = id,
                App = app,
                Platform = target.Platform,
                TargetKind = target.Kind,
                Environment = target.Environment,
                SealedTarget = seal.Seal(id, target),
                LastUsedOn = Today(),
            }
        );
        return id;
    }

    public async Task<bool> ReplaceTargetAsync(
        DbContext context,
        string phoneId,
        PushTarget target,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(target);
        // A database that ignores case finds the row also by another spelling of
        // the id, and the target would be sealed to that one.
        string? stored = await Phone(context, phoneId)
            .Select(row => row.Id)
            .SingleOrDefaultAsync(cancellationToken);
        if (!string.Equals(stored, phoneId, StringComparison.Ordinal))
        {
            return false;
        }
        byte[] sealedTarget = seal.Seal(phoneId, target);
        return await Phone(context, phoneId)
                .ExecuteUpdateAsync(
                    set =>
                        set.SetProperty(row => row.SealedTarget, sealedTarget)
                            .SetProperty(row => row.Platform, target.Platform)
                            .SetProperty(row => row.TargetKind, target.Kind)
                            .SetProperty(
                                row => row.Environment,
                                target.Environment
                            )
                            .SetProperty(
                                row => row.DeadSinceUtcTicks,
                                (long?)null
                            ),
                    cancellationToken
                ) == 1;
    }

    public async Task<bool> MarkUsedAsync(
        DbContext context,
        string phoneId,
        CancellationToken cancellationToken = default
    )
    {
        DateOnly today = Today();
        return await Phone(context, phoneId)
                .ExecuteUpdateAsync(
                    set => set.SetProperty(row => row.LastUsedOn, today),
                    cancellationToken
                ) == 1;
    }

    public async Task<bool> RemoveAsync(
        DbContext context,
        string phoneId,
        CancellationToken cancellationToken = default
    ) =>
        await Phone(context, phoneId).ExecuteDeleteAsync(cancellationToken)
        == 1;

    public async Task<PushHandleCreation> CreateHandleAsync(
        DbContext context,
        string phoneId,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(phoneId);
        if (context.ChangeTracker.HasChanges())
        {
            // The save below must not flush the changes of the host.
            throw new InvalidOperationException(
                "Create a handle before making other changes on the context, or after saving them."
            );
        }
        var created = new PushHandleCreation(
            PushHandleStatus.Created,
            PushPhoneSeal.NewId(),
            PushPhoneSeal.NewId()
        );
        if (context.Database.CurrentTransaction is not null)
        {
            return await InsertAsync(
                context,
                phoneId,
                created,
                cancellationToken
            );
        }
        bool again = false;
        return await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                // The commit of the attempt before may have reached the database.
                byte[] hash = PushPhoneSeal.Hash(created.Handle!);
                if (
                    again
                    && await context
                        .Set<PushHandleRecord>()
                        .AnyAsync(row => row.Hash == hash, cancellationToken)
                )
                {
                    return created;
                }
                again = true;
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                PushHandleCreation result = await InsertAsync(
                    context,
                    phoneId,
                    created,
                    cancellationToken
                );
                await transaction.CommitAsync(cancellationToken);
                return result;
            });
    }

    public async Task<bool> RevokeHandleAsync(
        DbContext context,
        string phoneId,
        string tag,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(phoneId);
        ArgumentNullException.ThrowIfNull(tag);
        return await context
                .Set<PushHandleRecord>()
                .Where(row => row.PhoneId == phoneId && row.Tag == tag)
                .ExecuteDeleteAsync(cancellationToken) == 1;
    }

    public async Task<int> ForgetAsync(
        DbContext context,
        TimeSpan silentFor,
        TimeSpan deadFor,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfLessThan(
            silentFor,
            TimeSpan.FromDays(1)
        );
        ArgumentOutOfRangeException.ThrowIfLessThan(deadFor, TimeSpan.Zero);
        DateOnly silent = Today().AddDays(-silentFor.Days);
        long dead = (clock.GetUtcNow() - deadFor).UtcTicks;
        DbSet<PushPhoneRecord> phones = context.Set<PushPhoneRecord>();
        return await ForgetAsync(
                phones.Where(row => row.LastUsedOn < silent),
                cancellationToken
            )
            + await ForgetAsync(
                phones.Where(row => row.DeadSinceUtcTicks <= dead),
                cancellationToken
            );
    }

    private static IQueryable<PushPhoneRecord> Phone(
        DbContext context,
        string phoneId
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(phoneId);
        return context.Set<PushPhoneRecord>().Where(row => row.Id == phoneId);
    }

    private async Task<int> ForgetAsync(
        IQueryable<PushPhoneRecord> old,
        CancellationToken cancellationToken
    )
    {
        int total = 0;
        while (true)
        {
            string[] ids = await old.OrderBy(row => row.Id)
                .Select(row => row.Id)
                .Take(BatchSize)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0)
            {
                return total;
            }
            // The age again: a phone used since the read stays.
            total += await old.Where(row => ids.Contains(row.Id))
                .ExecuteDeleteAsync(cancellationToken);
        }
    }

    private async Task<PushHandleCreation> InsertAsync(
        DbContext context,
        string phoneId,
        PushHandleCreation created,
        CancellationToken cancellationToken
    )
    {
        // Locks the row, so that calls at the same moment count one after the other.
        int found = await Phone(context, phoneId)
            .ExecuteUpdateAsync(
                set =>
                    set.SetProperty(
                        row => row.LastUsedOn,
                        row => row.LastUsedOn
                    ),
                cancellationToken
            );
        if (found == 0)
        {
            return new(PushHandleStatus.UnknownPhone);
        }
        if (
            await context
                .Set<PushHandleRecord>()
                .CountAsync(row => row.PhoneId == phoneId, cancellationToken)
            >= options.Value.HandlesPerPhone
        )
        {
            return new(PushHandleStatus.TooMany);
        }
        var record = new PushHandleRecord
        {
            Hash = PushPhoneSeal.Hash(created.Handle!),
            PhoneId = phoneId,
            Tag = created.Tag!,
        };
        context.Add(record);
        try
        {
            await context.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            context.Entry(record).State = EntityState.Detached;
        }
        return created;
    }

    private DateOnly Today() =>
        DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime);
}
