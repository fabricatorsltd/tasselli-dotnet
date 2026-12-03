using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;

namespace Tasselli.Detection.EntityFrameworkCore;

/// <summary>Registers the detection stage of the subject erasure.</summary>
public static class DetectionErasureRegistration
{
    /// <summary>
    /// Deletes the subject's signals over TContext (after redacting the
    /// deliveries of their alerts) and removes the request's actor keys from
    /// other signals. Requires AddTasselliSecurityAlerts over TContext,
    /// registered first; throws InvalidOperationException otherwise.
    /// </summary>
    public static IServiceCollection AddTasselliDetectionErasure<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        // An erasure over a context that holds no signals would report the
        // detection stage Done while the subject's signals stay.
        Type detection = DetectionRegistrationState
            .For(services)
            .DetectionContext
            ?? throw new InvalidOperationException(
                "AddTasselliDetectionErasure needs AddTasselliSecurityAlerts registered first."
            );
        if (detection != typeof(TContext))
        {
            throw new InvalidOperationException(
                "AddTasselliDetectionErasure must use the context of AddTasselliSecurityAlerts."
            );
        }
        services.TryAddSingleton<EfSecuritySignalEraser<TContext>>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                EfDetectionErasure<TContext>
            >()
        );
        return services;
    }
}

// The detection stage of a subject erasure (design 3.3): the signal eraser
// by account key, so a legacy key is erased like a current one. Signals
// still queued in memory on any node are written after this stage; the
// report asks for a rerun with the same ErasureId after FlushInterval
// (plus the longest node clock skew, which the guide asks the host to add).
// The delay counts from the erasure event: a rerun once FlushInterval has
// passed since the event asks for nothing more, so a host that obeys
// RerunAfter converges; an earlier rerun (a batch slice, an impatient
// retry) asks for the time left.
internal sealed class EfDetectionErasure<TContext>(
    EfSecuritySignalEraser<TContext> eraser,
    IOptions<DetectionOptions> options
) : ISubjectErasureStore
    where TContext : DbContext
{
    private const string Name = "tasselli.detection";

    string ISubjectErasureStore.Name => Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Detection;

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        TimeSpan? rerun = RerunAfter(scope, options.Value.FlushInterval);
        SignalErasureCounts counts;
        try
        {
            // A legacy scope (no request) touches only the old key's own
            // signals: the lane U contract names no other signal.
            counts = await eraser.EraseAccountKeyAsync(
                scope.AccountKey,
                scope.Request is null ? [] : scope.ActorKeys,
                scope.Probe,
                cancellationToken
            );
        }
        catch (InvalidOperationException error)
            when (error.Message == DetectionErrors.DecoyCheckUnavailable)
        {
            return
            [
                Failed("security_signals"),
                Failed("security_alert_deliveries"),
            ];
        }
        return
        [
            new(Name, "security_signals", SubjectErasureOutcome.Done)
            {
                Deleted = counts.Deleted,
                Redacted = counts.Redacted,
                Unreadable = counts.Unreadable,
                RerunAfter = rerun,
            },
            new(Name, "security_alert_deliveries", SubjectErasureOutcome.Done)
            {
                Redacted = counts.Deliveries,
            },
        ];
    }

    public override string ToString() => "[detection erasure]";

    private static TimeSpan? RerunAfter(
        SubjectErasureScope scope,
        TimeSpan flush
    )
    {
        if (scope.EventAt is not { } written)
        {
            return flush;
        }
        TimeSpan left = written + flush - scope.Now;
        return left > TimeSpan.Zero ? left : null;
    }

    private static SubjectErasureStoreReport Failed(string store) =>
        new(Name, store, SubjectErasureOutcome.Failed)
        {
            ErrorCode = DetectionErrors.DecoyCheckUnavailable,
        };
}
