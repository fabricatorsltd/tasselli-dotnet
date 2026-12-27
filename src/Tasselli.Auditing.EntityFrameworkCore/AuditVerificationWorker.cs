using System.Linq.Expressions;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Query;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

// Runs one verification at a time: the partitions take turns, and each gives
// its oldest one. A claim is one
// conditional update, and every later write is keyed by its lease token, so a
// worker that lost the lease or whose row is gone writes nothing.
internal sealed class AuditVerificationWorker<TContext>(
    IDbContextFactory<TContext> factory,
    IServiceScopeFactory scopes,
    IOptions<AuditVerificationWorkerOptions> options,
    TimeProvider clock,
    ILogger<AuditVerificationWorker<TContext>> logger
) : BackgroundService
    where TContext : DbContext
{
    internal const int MaximumAttempts = 3;
    internal const int MaximumIssues = 1_000;
    internal static readonly TimeSpan Lease = TimeSpan.FromMinutes(2);
    internal static readonly TimeSpan RetryDelay = TimeSpan.FromMinutes(1);

    // Another process can take the first ones meanwhile.
    private const int Candidates = 10;

    private static readonly TimeSpan MarkTimeout = TimeSpan.FromSeconds(30);

    // When this process last claimed a verification of a partition. SQL Server
    // can group names that differ by case, which then share a turn.
    private readonly Dictionary<string, long> _served = new(
        StringComparer.OrdinalIgnoreCase
    );
    private long _lastTurn;

    internal TimeSpan RenewEvery { get; init; } = TimeSpan.FromSeconds(30);

    internal TimeSpan PollEvery { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Removes what expired, then claims and runs one verification; false
    /// when there was none. The hosted loop calls it; tests call it directly.
    /// </summary>
    internal async Task<bool> RunOnceAsync(CancellationToken stoppingToken)
    {
        if (await ClaimAsync(stoppingToken) is not { } row)
        {
            return false;
        }
        await RunAsync(row, row.LeaseToken!.Value, stoppingToken);
        return true;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Execute)
        {
            logger.LogInformation(
                "Audit verifications are not run by this process (Execute is off)."
            );
            return;
        }
        try
        {
            while (true)
            {
                // The wait comes first: the other hosted services may still
                // load what the context needs.
                await Task.Delay(PollEvery, clock, stoppingToken);
                try
                {
                    while (await RunOnceAsync(stoppingToken)) { }
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    logger.LogError(
                        "Audit verification pass failed with {ErrorType}.",
                        error.GetType().Name
                    );
                }
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    private async Task<AuditVerificationRecord?> ClaimAsync(
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<AuditVerificationRecord> set =
            context.Set<AuditVerificationRecord>();
        long now = Now();
        await set.Where(row => row.ExpiresUtcTicks <= now)
            .ExecuteDeleteAsync(cancellationToken);
        // A process that died during the last attempt left nobody to end it.
        Guid[] dead = await set.AsNoTracking()
            .Where(row =>
                row.State == AuditVerificationState.Running
                && row.LeaseExpiresUtcTicks <= now
                && row.Attempts >= MaximumAttempts
            )
            .Select(row => row.Id)
            .Take(20)
            .ToArrayAsync(cancellationToken);
        foreach (Guid id in dead)
        {
            string ended = id.ToString("N");
            long expires = now + options.Value.Retention.Ticks;
            if (
                await set.Where(row =>
                        row.Id == id
                        && row.State == AuditVerificationState.Running
                        && row.LeaseExpiresUtcTicks <= now
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            Finish(
                                update,
                                AuditVerificationState.Failed,
                                ended,
                                expires,
                                null,
                                AuditErrorCodes.VerificationFailed
                            ),
                        cancellationToken
                    ) == 1
            )
            {
                logger.LogError(
                    "Audit verification {Id} ended as {State}: the lease of its last attempt ran out.",
                    id,
                    AuditVerificationState.Failed
                );
            }
        }
        Expression<Func<AuditVerificationRecord, bool>> claimable = row =>
            row.ExpiresUtcTicks > now
            && row.Attempts < MaximumAttempts
            && (
                row.State == AuditVerificationState.Waiting
                    && row.DueUtcTicks <= now
                || row.State == AuditVerificationState.Running
                    && row.LeaseExpiresUtcTicks <= now
            );
        List<(Guid Id, string Partition)> candidates = await CandidatesAsync(
            set.AsNoTracking().Where(claimable),
            set.AsNoTracking()
                .Where(row =>
                    row.State == AuditVerificationState.Running
                    && row.LeaseExpiresUtcTicks > now
                ),
            now,
            cancellationToken
        );
        var token = Guid.NewGuid();
        foreach ((Guid id, string partition) in candidates)
        {
            long? until = now + Lease.Ticks;
            long expires = now + options.Value.Retention.Ticks;
            if (
                await set.Where(row => row.Id == id)
                    .Where(claimable)
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    AuditVerificationState.Running
                                )
                                .SetProperty(row => row.LeaseToken, token)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    until
                                )
                                .SetProperty(
                                    row => row.ExpiresUtcTicks,
                                    expires
                                )
                                .SetProperty(
                                    row => row.Attempts,
                                    row => row.Attempts + 1
                                ),
                        cancellationToken
                    ) == 1
            )
            {
                _lastTurn = Math.Max(now, _lastTurn + 1);
                _served[partition] = _lastTurn;
                // Claimed: read it whatever the host does, so that a stop
                // gives it back.
                using var limit = new CancellationTokenSource(MarkTimeout);
                return await set.AsNoTracking()
                    .SingleOrDefaultAsync(
                        row => row.Id == id && row.LeaseToken == token,
                        limit.Token
                    );
            }
        }
        return null;
    }

    // The oldest verifications of the partition that waits longest for its
    // turn, then those of the next ones; a partition that another process works
    // for comes last. Many persons of one tenant wait
    // behind each other and not in front of another tenant.
    private async Task<List<(Guid Id, string Partition)>> CandidatesAsync(
        IQueryable<AuditVerificationRecord> claimable,
        IQueryable<AuditVerificationRecord> running,
        long now,
        CancellationToken cancellationToken
    )
    {
        // Longer than any row waits, so a turn that old decides nothing.
        long forgotten = now - options.Value.Retention.Ticks;
        foreach (
            string partition in _served
                .Where(turn => turn.Value < forgotten)
                .Select(turn => turn.Key)
                .ToArray()
        )
        {
            _served.Remove(partition);
        }
        var chains = await claimable
            .GroupBy(row => row.ChainId)
            .Select(group => new
            {
                ChainId = group.Key,
                Oldest = group.Min(row => row.CreatedUtcTicks),
            })
            .ToListAsync(cancellationToken);
        if (chains.Count == 0)
        {
            return [];
        }
        var busy = (
            await running
                .Select(row => row.ChainId)
                .Distinct()
                .ToListAsync(cancellationToken)
        )
            .Select(Partition)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var candidates = new List<(Guid Id, string Partition)>();
        foreach (
            var turn in chains
                .GroupBy(
                    chain => Partition(chain.ChainId),
                    StringComparer.OrdinalIgnoreCase
                )
                .OrderBy(turn => busy.Contains(turn.Key))
                .ThenBy(turn => _served.GetValueOrDefault(turn.Key))
                .ThenBy(turn => turn.Min(chain => chain.Oldest))
        )
        {
            string[] ids = [.. turn.Select(chain => chain.ChainId)];
            Guid[] rows = await claimable
                .Where(row => ids.Contains(row.ChainId))
                .OrderBy(row => row.CreatedUtcTicks)
                .ThenBy(row => row.Id)
                .Select(row => row.Id)
                .Take(Candidates - candidates.Count)
                .ToArrayAsync(cancellationToken);
            candidates.AddRange(rows.Select(id => (id, turn.Key)));
            if (candidates.Count >= Candidates)
            {
                break;
            }
        }
        return candidates;
    }

    private static string Partition(string chainId) =>
        AuditChains.TryParse(chainId, out _, out string partition)
            ? partition
            : chainId;

    private async Task RunAsync(
        AuditVerificationRecord row,
        Guid token,
        CancellationToken stoppingToken
    )
    {
        long started = clock.GetTimestamp();
        using var deadline = new CancellationTokenSource(
            options.Value.MaximumDuration,
            clock
        );
        using var lost = new CancellationTokenSource();
        using var work = CancellationTokenSource.CreateLinkedTokenSource(
            stoppingToken,
            deadline.Token,
            lost.Token
        );
        using var ended = new CancellationTokenSource();
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        Task renewals = RenewWhileAsync(
            row.Id,
            token,
            lost.CancelAsync,
            ended.Token
        );
        bool failure = false;
        AuditVerificationReport? report = null;
        Exception? thrown = null;
        try
        {
            report = await VerifyAsync(
                scope.ServiceProvider,
                row,
                () => failure = true,
                work.Token
            );
        }
        catch (Exception error)
        {
            thrown = error;
        }
        finally
        {
            await ended.CancelAsync();
            await renewals;
        }
        if (thrown is null)
        {
            try
            {
                // The row, the lease or the host may be gone by now.
                work.Token.ThrowIfCancellationRequested();
                if (report is null)
                {
                    // Entries were retired during the walk: a new attempt.
                    await RetryAsync(row, token, TimeSpan.Zero, started);
                    return;
                }
                if (!await RenewAsync(row.Id, token, stoppingToken))
                {
                    return;
                }
                await RecordAsync(scope.ServiceProvider, row, report);
            }
            catch (Exception error)
            {
                thrown = error;
            }
        }
        if (thrown is not null)
        {
            // The tokens say why it ended: a canceled command does not always
            // throw OperationCanceledException.
            if (lost.IsCancellationRequested)
            {
                return;
            }
            if (stoppingToken.IsCancellationRequested)
            {
                await GiveBackAsync(row.Id, token);
            }
            else if (deadline.IsCancellationRequested)
            {
                await FailAsync(
                    row.Id,
                    token,
                    AuditErrorCodes.VerificationTimedOut,
                    started
                );
            }
            else
            {
                logger.LogError(
                    "Audit verification {Id} failed with {ErrorType}.",
                    row.Id,
                    thrown.GetType().Name
                );
                await RetryAsync(row, token, RetryDelay, started);
            }
            return;
        }
        if (
            await EndAsync(
                row.Id,
                token,
                JsonSerializer.Serialize(
                    report,
                    EfAuditVerifications<TContext>.Json
                ),
                null
            )
        )
        {
            if (failure)
            {
                AuditMetrics.VerificationFailures.Add(1);
            }
            Log(row.Id, AuditVerificationState.Done, started);
        }
    }

    // Null when the retirement of the chain changed during the walk.
    private static async Task<AuditVerificationReport?> VerifyAsync(
        IServiceProvider services,
        AuditVerificationRecord row,
        Action failed,
        CancellationToken cancellationToken
    )
    {
        AuditVerificationInput input =
            JsonSerializer.Deserialize<AuditVerificationInput>(
                row.Input!,
                EfAuditVerifications<TContext>.Json
            )!;
        IAuditChainSources chains =
            services.GetRequiredService<IAuditChainSources>();
        IAuditChainSource source = await chains.ForChainAsync(
            row.ChainId,
            cancellationToken
        ) ?? throw new InvalidOperationException("No source holds the chain.");
        AuditRetirement? before = await source.ReadOriginAsync(
            row.ChainId,
            cancellationToken
        );
        AuditVerificationReport report = await AuditVerificationRun.VerifyAsync(
            services.GetRequiredService<AuditChainVerifier>(),
            source,
            row.ChainId,
            services.GetRequiredService<AuditVerificationKeys>(),
            chains,
            new AuditVerificationOptions
            {
                FromSequence = input.FromSequence,
                ToSequence = input.ToSequence,
                TrustedCheckpoints = input.TrustedCheckpoints,
                MaximumIssues = MaximumIssues,
                Failure = failed,
            },
            cancellationToken
        );
        AuditRetirement? after = await source.ReadOriginAsync(
            row.ChainId,
            cancellationToken
        );
        // By id: the receipt of an anchor is written later on the same row.
        return after?.Id == before?.Id ? report : null;
    }

    // The same event as the synchronous route. Once it starts, a host stop
    // does not cancel it.
    private static async Task RecordAsync(
        IServiceProvider services,
        AuditVerificationRecord row,
        AuditVerificationReport report
    )
    {
        var inspection = new AuditInspection(
            AuditInspection.Verified,
            row.ChainId,
            report.FromSequence,
            report.LastSequence
        )
        {
            SubjectKey = row.PersonKey,
            OnBehalfOfKey = row.OnBehalfOfKey,
        };
        using var limit = new CancellationTokenSource(MarkTimeout);
        foreach (
            IAuditInspectionRecorder recorder in services.GetServices<IAuditInspectionRecorder>()
        )
        {
            await recorder.RecordAsync(inspection, limit.Token);
        }
    }

    // Renews until the attempt ends. A database error is tried again at the
    // next turn; no row means the lease or the row is gone.
    private async Task RenewWhileAsync(
        Guid id,
        Guid token,
        Func<Task> lost,
        CancellationToken ended
    )
    {
        while (!ended.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(RenewEvery, clock, ended);
                if (!await RenewAsync(id, token, ended))
                {
                    await lost();
                    return;
                }
            }
            catch (OperationCanceledException)
                when (ended.IsCancellationRequested)
            {
                return;
            }
            catch (Exception error)
            {
                logger.LogWarning(
                    "Audit verification {Id} could not renew its lease ({ErrorType}).",
                    id,
                    error.GetType().Name
                );
            }
        }
    }

    // The row does not expire while its attempt runs.
    private async Task<bool> RenewAsync(
        Guid id,
        Guid token,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        long? until = now + Lease.Ticks;
        long expires = now + options.Value.Retention.Ticks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await Held(context, id, token)
                .Where(row => row.LeaseExpiresUtcTicks > now)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.LeaseExpiresUtcTicks, until)
                            .SetProperty(row => row.ExpiresUtcTicks, expires),
                    cancellationToken
                ) == 1;
    }

    // Another attempt after the delay, or failed when none is left.
    private Task RetryAsync(
        AuditVerificationRecord row,
        Guid token,
        TimeSpan delay,
        long started
    )
    {
        if (row.Attempts >= MaximumAttempts)
        {
            return FailAsync(
                row.Id,
                token,
                AuditErrorCodes.VerificationFailed,
                started
            );
        }
        long due = Now() + delay.Ticks;
        long expires = due + options.Value.Retention.Ticks;
        return MarkAsync(row.Id, token, (held, cancellationToken) =>
            held.ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            item => item.State,
                            AuditVerificationState.Waiting
                        )
                        .SetProperty(item => item.DueUtcTicks, due)
                        .SetProperty(item => item.ExpiresUtcTicks, expires)
                        .SetProperty(item => item.LeaseToken, (Guid?)null)
                        .SetProperty(
                            item => item.LeaseExpiresUtcTicks,
                            (long?)null
                        ),
                cancellationToken
            )
        );
    }

    // A host stop: the row waits again and the attempt does not count.
    private Task<bool> GiveBackAsync(Guid id, Guid token) =>
        MarkAsync(id, token, (held, cancellationToken) =>
            held.ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            item => item.State,
                            AuditVerificationState.Waiting
                        )
                        .SetProperty(item => item.LeaseToken, (Guid?)null)
                        .SetProperty(
                            item => item.LeaseExpiresUtcTicks,
                            (long?)null
                        )
                        .SetProperty(
                            item => item.Attempts,
                            item => item.Attempts - 1
                        ),
                cancellationToken
            )
        );

    private async Task FailAsync(
        Guid id,
        Guid token,
        string error,
        long started
    )
    {
        if (await EndAsync(id, token, null, error))
        {
            Log(id, AuditVerificationState.Failed, started);
        }
    }

    private Task<bool> EndAsync(
        Guid id,
        Guid token,
        string? report,
        string? error
    )
    {
        string ended = id.ToString("N");
        long expires = Now() + options.Value.Retention.Ticks;
        AuditVerificationState state = error is null
            ? AuditVerificationState.Done
            : AuditVerificationState.Failed;
        return MarkAsync(id, token, (held, cancellationToken) =>
            held.ExecuteUpdateAsync(
                update => Finish(update, state, ended, expires, report, error),
                cancellationToken
            )
        );
    }

    // Every end clears the input and the lease and frees the owner's key.
    private static void Finish(
        UpdateSettersBuilder<AuditVerificationRecord> update,
        AuditVerificationState state,
        string ended,
        long expires,
        string? report,
        string? error
    ) =>
        update
            .SetProperty(row => row.State, state)
            .SetProperty(row => row.ActiveKey, ended)
            .SetProperty(row => row.ExpiresUtcTicks, expires)
            .SetProperty(row => row.Report, report)
            .SetProperty(row => row.Error, error)
            .SetProperty(row => row.Input, (string?)null)
            .SetProperty(row => row.LeaseToken, (Guid?)null)
            .SetProperty(row => row.LeaseExpiresUtcTicks, (long?)null);

    // On its own token, not the host's. A write that fails is logged: the
    // lease then ends and the row is claimed again.
    private async Task<bool> MarkAsync(
        Guid id,
        Guid token,
        Func<
            IQueryable<AuditVerificationRecord>,
            CancellationToken,
            Task<int>
        > mark
    )
    {
        try
        {
            using var limit = new CancellationTokenSource(MarkTimeout);
            await using TContext context = await factory.CreateDbContextAsync(
                limit.Token
            );
            return await mark(Held(context, id, token), limit.Token) == 1;
        }
        catch (Exception error)
        {
            logger.LogError(
                "Audit verification {Id} could not be written ({ErrorType}).",
                id,
                error.GetType().Name
            );
            return false;
        }
    }

    private static IQueryable<AuditVerificationRecord> Held(
        TContext context,
        Guid id,
        Guid token
    ) =>
        context
            .Set<AuditVerificationRecord>()
            .Where(row =>
                row.Id == id
                && row.LeaseToken == token
                && row.State == AuditVerificationState.Running
            );

    private void Log(Guid id, AuditVerificationState state, long started)
    {
        if (logger.IsEnabled(LogLevel.Information))
        {
            logger.LogInformation(
                "Audit verification {Id} ended as {State} after {Duration}.",
                id,
                state,
                clock.GetElapsedTime(started)
            );
        }
    }

    private long Now() => clock.GetUtcNow().UtcTicks;
}
