using System.Collections.Immutable;
using System.Globalization;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery;

internal enum RecoveryKind
{
    // Every step, with the values of the request.
    New = 0,

    // The steps that an attempt which stopped did not reach.
    Resumed = 1,

    // Every step again, in place of a run in progress.
    Restarted = 2,

    // After a completed recovery, the steps that only this process has.
    Missing = 3,
}

// What a run is going to do. Next is the row as the run takes it, without its
// lease. Repeats says that it runs again what an attempt without a history did.
internal sealed record RecoveryPlan(
    RecoveryKind Kind,
    RecoveryState Next,
    bool Repeats = false
);

// The decisions of the start check and of a run, on what they read. They
// write nothing and call nothing.
internal static class RecoveryRules
{
    // The form that AuthenticationRules.ActorKey accepts, in a package that
    // this one does not reference. A step that refused the actor would do so
    // after the steps before it changed their rows.
    private const int ActorKeyLength = 128;

    // Why the host must not start on this row, or null when it may.
    public static string? StopsStart(
        RecoveryState state,
        RecoveryOptions options,
        RecoverySteps steps
    )
    {
        if (state.RunId is not null)
        {
            return "A recovery of this database is in progress or stopped before its end. Run the recovery command again with the same values until it succeeds.";
        }
        if (state.Environment != options.Environment)
        {
            return $"The database belongs to the environment '{state.Environment}' and this host is '{options.Environment}'. When it is a copy, run the recovery with the purpose Copy and that SourceEnvironment.";
        }
        if (state.Generation < options.Generation)
        {
            return $"The database is at the recovery generation {state.Generation} and this host expects {options.Generation}. Run the recovery when the database was restored; when nothing was restored, set the number back.";
        }
        ImmutableArray<string> missing = Missing(state, steps);
        return missing.IsEmpty
            ? null
            : "The last recovery did not run these steps of this process: "
                + string.Join(", ", missing)
                + ". Stop every process and run the recovery command from this one, with the same values; or, when a step is new and its rows need nothing, record it with AcknowledgeStepAsync.";
    }

    // Throws when the request alone cannot be right.
    public static void Check(RecoveryRequest request, DateTimeOffset now)
    {
        CheckActor(request.ActorKey, nameof(request));
        if (!Enum.IsDefined(request.Purpose))
        {
            throw new ArgumentException(
                "The purpose is not known.",
                nameof(request)
            );
        }
        if (request.RestorePoint == default)
        {
            throw new ArgumentException(
                "The restore point is required.",
                nameof(request)
            );
        }
        if (request.RestorePoint > now || request.StoppedAt > now)
        {
            throw new ArgumentException(
                "The restore point and the stop instant cannot be in the future.",
                nameof(request)
            );
        }
        if (request.StoppedAt < request.RestorePoint)
        {
            throw new ArgumentException(
                "The old system cannot have stopped before the restore point.",
                nameof(request)
            );
        }
        if (
            request.SourceEnvironment is { } source
            && !RecoveryOptionsCheck.IsEnvironment(source)
        )
        {
            throw new ArgumentException(
                "The source environment has 1 to 64 characters, without spaces around them.",
                nameof(request)
            );
        }
    }

    public static void CheckActor(string actorKey, string parameter)
    {
        if (
            string.IsNullOrEmpty(actorKey)
            || actorKey.Length > ActorKeyLength
            || actorKey.Any(c =>
                !char.IsAsciiLetterOrDigit(c)
                && c is not ('.' or '_' or ':' or '-')
            )
        )
        {
            throw new ArgumentException(
                "The actor key has 1 to 128 ASCII letters, digits, '.', '_', ':' or '-'.",
                parameter
            );
        }
    }

    // Throws when the request does not fit the row.
    public static RecoveryPlan Plan(
        RecoveryState? state,
        RecoveryRequest request,
        RecoveryOptions options,
        RecoverySteps steps,
        DateTimeOffset now
    )
    {
        if (state is null)
        {
            if (request.SourceEnvironment is not { } source)
            {
                throw Refused(
                    "The database does not say which environment it comes from. Set SourceEnvironment."
                );
            }
            CheckEnvironment(source, request, options);
            return request.Restart
                ? throw NothingToRestart()
                : Begin(
                    RecoveryKind.New,
                    new RecoveryState { Environment = source },
                    request,
                    now
                );
        }
        if (
            request.SourceEnvironment is not null
            && request.SourceEnvironment != state.Environment
        )
        {
            throw Refused(
                $"The database belongs to the environment '{state.Environment}' and SourceEnvironment is '{request.SourceEnvironment}'."
            );
        }
        if (state.LeaseToken is not null && state.LeaseExpires > now)
        {
            throw Busy(state.LeaseExpires);
        }
        // Its last recovery is complete, or was when the run in progress began.
        bool reached =
            state.Environment == options.Environment
            && state.Generation >= options.Generation;
        if (!reached)
        {
            CheckEnvironment(state.Environment, request, options);
        }
        if (state.RunId is null)
        {
            if (request.Restart)
            {
                throw NothingToRestart();
            }
            if (!reached)
            {
                return Begin(RecoveryKind.New, state, request, now);
            }
            if (Missing(state, steps).IsEmpty)
            {
                throw Refused(
                    $"The database is at the generation {state.Generation} already and no step of this process is missing. After another restore, raise the generation first."
                );
            }
            CheckSame(state, request);
            return new(
                RecoveryKind.Missing,
                state with
                {
                    RunId = Guid.NewGuid(),
                }
            );
        }
        if (!request.Restart)
        {
            CheckSame(state, request);
            // The steps of the other processes too: this run can end without
            // them, and then those processes miss them at their start.
            RecoveryState next = options.WithoutHistory
                ? state
                : state.ForgetWithoutHistory();
            return new(
                RecoveryKind.Resumed,
                next,
                !options.WithoutHistory && state.HadNoHistory
            );
        }
        // The rest of a completed recovery takes no new values: hosts have
        // worked on the database since. A first recovery at the generation 0
        // looks the same in the row, and may begin again.
        return reached && state.Generation > 0
                ? throw Refused(
                    "This run only adds missing steps to a completed recovery and cannot begin again. Run it with its own values, or restore again and raise the generation."
                )
            : reached && request.Purpose != state.Purpose
                ? throw Different(state)
            : Begin(RecoveryKind.Restarted, state, request, now) with
            {
                Repeats =
                    state.HadNoHistory
                    && !options.WithoutHistory
                    && request.Purpose != RecoveryPurpose.Copy,
            };
    }

    // Whether to look for rows newer than the restore point. The rows that the
    // run itself wrote are newer, so only a restore point that nobody checked
    // is worth the search.
    public static bool ChecksNewest(
        RecoveryPlan plan,
        RecoveryState? seen,
        RecoveryRequest request
    ) =>
        plan.Kind == RecoveryKind.New
        || plan.Kind == RecoveryKind.Restarted
            && request.RestorePoint != seen?.RestorePoint;

    // The newest row a database restored to the restore point can have.
    public static void CheckNewest(
        DateTimeOffset? newest,
        RecoveryRequest request,
        RecoveryOptions options
    )
    {
        if (
            newest - options.MaxClockSkew > request.RestorePoint
            && !request.AcceptNewerRows
        )
        {
            throw Refused(
                $"The database has a row of {Text(newest)}, after the restore point {Text(request.RestorePoint)}: it was not restored, or to another instant. Restore it again. Never move the restore point: every event before it would be lost. Set AcceptNewerRows only when you know where the row comes from."
            );
        }
    }

    // Why a step cannot be recorded without running it, or null when it can.
    public static string? StopsAcknowledgement(
        RecoveryState? state,
        string stepName,
        RecoveryOptions options,
        RecoverySteps steps
    ) =>
        state?.RunId is not null ? "A recovery of this database is in progress."
        : state?.RestorePoint is null
        || state.Environment != options.Environment
        || state.Generation < options.Generation
            ? "No recovery of this environment and generation has run."
        : !Missing(state, steps).Contains(stepName, StringComparer.Ordinal)
            ? $"The step '{stepName}' is not missing in this process."
        : null;

    public static InvalidOperationException Refused(string reason) =>
        new(reason);

    public static InvalidOperationException Busy(DateTimeOffset? until) =>
        new(
            "Another run works on this database"
                + (until is null ? "." : $", until {Text(until)} at least.")
                + " End its process before you run another one."
        );

    // A database that never had a recovery is not behind any step.
    private static ImmutableArray<string> Missing(
        RecoveryState state,
        RecoverySteps steps
    ) => state.RestorePoint is null ? [] : steps.Missing(state);

    private static void CheckEnvironment(
        string source,
        RecoveryRequest request,
        RecoveryOptions options
    )
    {
        bool own = source == options.Environment;
        if (own != (request.Purpose == RecoveryPurpose.Production))
        {
            throw Refused(
                own
                    ? $"The database belongs to this environment, '{source}'. A copy is for another one; use the purpose Production."
                    : $"The database belongs to the environment '{source}' and this host is '{options.Environment}'. Only the purpose Copy can run here."
            );
        }
    }

    private static void CheckSame(RecoveryState state, RecoveryRequest request)
    {
        if (
            request.RestorePoint != state.RestorePoint
            || request.Purpose != state.Purpose
            || request.StoppedAt is not null
                && request.StoppedAt != state.StoppedAt
        )
        {
            throw Different(state);
        }
    }

    private static InvalidOperationException Different(RecoveryState state) =>
        Refused(
            $"The recovery of this database has the purpose {state.Purpose}, the restore point {Text(state.RestorePoint)} and the stop instant {Text(state.StoppedAt)}. Use the same values; only a run in progress can begin again with others, with Restart."
        );

    private static InvalidOperationException NothingToRestart() =>
        Refused("No run is in progress, so there is nothing to restart.");

    // The steps of an earlier recovery never count for this one.
    private static RecoveryPlan Begin(
        RecoveryKind kind,
        RecoveryState state,
        RecoveryRequest request,
        DateTimeOffset now
    )
    {
        RecoveryState next = state with
        {
            RestorePoint = request.RestorePoint,
            StoppedAt = request.StoppedAt ?? now,
            Purpose = request.Purpose,
            Steps = "{}",
            RunId = Guid.NewGuid(),
        };
        // What an attempt without a history left is still there.
        return new(kind, state.HadNoHistory ? next.NoteNoHistory() : next);
    }

    // With every digit: an operator copies it into the next command.
    private static string Text(DateTimeOffset? instant) =>
        instant?.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)
        ?? "none";
}
