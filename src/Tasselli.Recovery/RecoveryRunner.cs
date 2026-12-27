using System.Collections.Immutable;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

// Everything that can refuse a run comes before the claim, which is its first
// write. After it the run goes from step to step and records each one.
internal sealed class RecoveryRunner(
    IRecoveryStateStore store,
    IEnumerable<IRecoveryStep> steps,
    IOptions<RecoveryOptions> options,
    TimeProvider clock,
    ILogger<RecoveryRunner> logger,
    IRecoveryHistory? history = null
) : IRecoveryRunner
{
    public const string NoHistory =
        "No IRecoveryHistory is registered. Register one, or set RecoveryOptions.WithoutHistory when the host has no log outside the database.";

    // How long a completed proof lives. It depends on the session version of
    // the account alone, which a recovery does not raise.
    private static readonly TimeSpan ProofLifetime = TimeSpan.FromMinutes(5);
    private static readonly RecoveryStepResult NotApplicable = new(
        RecoveryOutcome.NotApplicable,
        []
    );
    private const int AcknowledgeAttempts = 5;

    private readonly RecoveryOptions _options = options.Value;

    // A host that says it has no history has none, also when it registers one:
    // its log can be lost.
    private readonly IRecoveryHistory? _history = options.Value.WithoutHistory
        ? null
        : history;

    public async Task<RecoveryReport> RunAsync(
        RecoveryRequest request,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        DateTimeOffset now = clock.GetUtcNow();
        RecoveryRules.Check(request, now);
        if (_history is null && !_options.WithoutHistory)
        {
            throw RecoveryRules.Refused(NoHistory);
        }
        RecoverySteps known = await RecoverySteps.LoadAsync(
            steps,
            cancellationToken
        );
        RecoveryState? seen = await store.ReadAsync(cancellationToken);
        RecoveryPlan plan = RecoveryRules.Plan(
            seen,
            request,
            _options,
            known,
            now
        );
        DateTimeOffset? newest = null;
        if (RecoveryRules.ChecksNewest(plan, seen, request))
        {
            newest = await NewestAsync(known, cancellationToken);
            RecoveryRules.CheckNewest(newest, request, _options);
        }
        RecoveryHistoryReading? read = null;
        if (_history is not null && request.Purpose != RecoveryPurpose.Copy)
        {
            read = await CheckHistoryAsync(
                _history,
                request,
                known.Erases
                    || plan.Next.Marks().ContainsKey(RecoverySteps.Erasure),
                cancellationToken
            );
        }
        var run = new RecoveryRun(
            store,
            clock,
            _history,
            _options,
            request,
            plan.Next
        );
        if (request.Apply && !await run.ClaimAsync(seen, cancellationToken))
        {
            throw RecoveryRules.Busy(null);
        }
        var reports = new List<RecoveryStepReport>();
        bool succeeded;
        try
        {
            succeeded = await RunStepsAsync(
                run,
                known,
                reports,
                cancellationToken
            );
            if (succeeded && request.Apply)
            {
                await WaitForProofsAsync(run, cancellationToken);
                await run.CompleteAsync(cancellationToken);
            }
        }
        catch (Exception)
        {
            await run.ReleaseAsync();
            throw;
        }
        if (!succeeded)
        {
            await run.ReleaseAsync();
        }
        return new(
            run.RunId,
            request.Purpose,
            request.Apply,
            succeeded,
            newest,
            [.. reports],
            [
                .. known
                    .Entries.Select(entry => entry.Step)
                    .OfType<IRecoveryErasureStep>()
                    .SelectMany(step => step.Incomplete)
                    .Distinct(),
            ]
        )
        {
            HistoryEvents = read?.Events,
            NewestHistoryEntry = read?.Newest,
            First = RecoveryNotes.First(run, known),
            Short = RecoveryNotes.Short(run, read, _options.MaxClockSkew),
            Unknown = RecoveryNotes.Unknown(run, known, plan.Repeats, read),
        };
    }

    public async Task AcknowledgeStepAsync(
        string stepName,
        string actorKey,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stepName);
        RecoveryRules.CheckActor(actorKey, nameof(actorKey));
        RecoverySteps known = await RecoverySteps.LoadAsync(
            steps,
            cancellationToken
        );
        for (int attempt = 0; attempt < AcknowledgeAttempts; attempt++)
        {
            RecoveryState? seen = await store.ReadAsync(cancellationToken);
            if (
                RecoveryRules.StopsAcknowledgement(
                    seen,
                    stepName,
                    _options,
                    known
                ) is
                { } reason
            )
            {
                throw RecoveryRules.Refused(reason);
            }
            if (
                await store.ReplaceAsync(
                    seen!,
                    seen!.Mark(
                        known.Covered(stepName),
                        new(RecoveryStepState.Acknowledged, actorKey)
                    ),
                    cancellationToken
                )
            )
            {
                return;
            }
        }
        throw RecoveryRules.Busy(null);
    }

    private static async Task<DateTimeOffset?> NewestAsync(
        RecoverySteps known,
        CancellationToken cancellationToken
    )
    {
        DateTimeOffset? newest = null;
        foreach (RecoveryStepEntry entry in known.Entries)
        {
            if (
                entry.Applies
                && await entry.Step.NewestRowAsync(cancellationToken) is { } row
                && !(row <= newest)
            )
            {
                newest = row;
            }
        }
        return newest;
    }

    // Reads all of it: a log that does not reach back far enough can say so at
    // its end.
    private async Task<RecoveryHistoryReading> CheckHistoryAsync(
        IRecoveryHistory log,
        RecoveryRequest request,
        bool erases,
        CancellationToken cancellationToken
    )
    {
        bool erased = false;
        long events = 0;
        DateTimeOffset? newest;
        try
        {
            await foreach (
                RecoveryEvent item in log.ReadAsync(
                    request.RestorePoint - _options.MaxClockSkew,
                    cancellationToken
                )
            )
            {
                events++;
                erased |= item is SubjectErased;
            }
            newest = await log.NewestAsync(cancellationToken);
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            // Without the inner exception, whose text a host would print.
            RecoveryLog.HistoryFailed(logger, error);
            throw new InvalidOperationException(
                "The history of the recovery could not be read: "
                    + error.GetType().Name
                    + ". The log has the stack trace."
            );
        }
        if (erased && !erases)
        {
            throw RecoveryRules.Refused(
                "The history has erased people and this process has no ISubjectEraser. Run the recovery from the process that erases."
            );
        }
        return new(events, newest);
    }

    // False when a step failed. The report has every step that this call
    // looked at, and not those of an earlier attempt.
    private async Task<bool> RunStepsAsync(
        RecoveryRun run,
        RecoverySteps known,
        List<RecoveryStepReport> reports,
        CancellationToken cancellationToken
    )
    {
        bool apply = run.Request.Apply;
        foreach (RecoveryStepEntry entry in known.Entries)
        {
            if (!entry.Applies)
            {
                reports.Add(new(entry.Step.Name, NotApplicable));
                continue;
            }
            bool skipped = entry.SkippedBy(run.Request.Purpose);
            bool recorded = entry.Names.All(run.Row.Marks().ContainsKey);
            // The keys are those of the process that ran before, and this one
            // may not have them. Such a step writes nothing.
            if (recorded && (skipped || entry.Step.Stage != RecoveryStage.Keys))
            {
                continue;
            }
            if (skipped)
            {
                if (apply)
                {
                    await run.RecordAsync(
                        entry.Names,
                        RecoveryStepState.Skipped,
                        cancellationToken
                    );
                }
                reports.Add(new(entry.Step.Name, NotApplicable));
                continue;
            }
            // The audit event says that the recovery is complete, so nothing
            // but the last write comes after it.
            if (apply && entry.Step.Stage == RecoveryStage.Audit)
            {
                await WaitForProofsAsync(run, cancellationToken);
            }
            await run.ContinueAsync(cancellationToken);
            RecoveryStepResult result = await RunStepAsync(
                run,
                entry.Step,
                cancellationToken
            );
            reports.Add(new(entry.Step.Name, result));
            if (result.Outcome == RecoveryOutcome.Failed)
            {
                return false;
            }
            if (apply && !recorded)
            {
                await run.RecordAsync(
                    entry.Names,
                    RecoveryStepState.Done,
                    cancellationToken
                );
            }
        }
        return true;
    }

    private async Task<RecoveryStepResult> RunStepAsync(
        RecoveryRun run,
        IRecoveryStep step,
        CancellationToken cancellationToken
    )
    {
        RecoveryStepResult result;
        try
        {
            result = await step.RunAsync(run, cancellationToken);
            // Any other answer leaves work that the gate would not see.
            if (
                result.Outcome != RecoveryOutcome.Done
                && (
                    run.Request.Apply
                    || result.Outcome != RecoveryOutcome.WouldChange
                )
            )
            {
                result = result with { Outcome = RecoveryOutcome.Failed };
            }
        }
        catch (Exception error)
            when (error is not RecoveryLeaseLostException
                && !cancellationToken.IsCancellationRequested
            )
        {
            // The message can hold an address or a key.
            RecoveryLog.StepFailed(logger, step.Name, error);
            result = new(
                RecoveryOutcome.Failed,
                ImmutableDictionary<string, long>.Empty.Add(
                    error.GetType().Name,
                    1
                )
            );
        }
        // A step can hide the exception, or wrap it.
        return run.Lost ? throw new RecoveryLeaseLostException() : result;
    }

    // Until then a proof of the restore point can still start a session.
    private Task WaitForProofsAsync(
        RecoveryRun run,
        CancellationToken cancellationToken
    ) =>
        RecoveryWait.UntilAsync(
            run,
            clock,
            run.Request.RestorePoint + _options.MaxClockSkew + ProofLifetime,
            cancellationToken
        );
}
