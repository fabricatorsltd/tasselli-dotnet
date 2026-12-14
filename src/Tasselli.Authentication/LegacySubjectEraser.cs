using System.Diagnostics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// Prior-key erasure (lane U contract). Up to 0.28 a user id was any text,
// and K hashed it as given; a subject re-enrolled under a Guid left rows
// under that old K. Every check runs before any write, and any failed check
// refuses with nothing written: the configured authority, a non-canonical
// legacy text (a canonical one is a current subject), the product's
// confirmation of the exact tuple, the identity binding of the old K and
// its tenant binding, the decoy check and the ErasureId conflict check.
// The stores receive only the old K and the exact legacy text, never the
// replacement user id, so nothing keyed by a current K can be reached. No
// product participant and no legacy token store runs: the product erases
// its own rows in its migration job.
internal sealed class LegacySubjectEraser(
    ISubjectErasureIdentity identity,
    IEnumerable<ISubjectErasureStore> stores,
    ILegacySubjectErasureAuthorizer authorizer,
    IOptions<StrongAuthenticationOptions> authentication,
    IOptions<SubjectErasureOptions> options,
    TimeProvider clock,
    IDecoyCatalog? catalog = null,
    ISecuritySignalWriter? signals = null
) : ILegacySubjectEraser
{
    private readonly SubjectErasureStages _stages = new(stores, []);

    public async Task<SubjectErasureReport> EraseLegacyAsync(
        LegacySubjectErasureRequest request,
        CancellationToken cancellationToken
    )
    {
        using Activity? activity = SubjectErasureTelemetry.Start("legacy");
        try
        {
            return SubjectErasureTelemetry.Outcome(
                activity,
                await EraseLegacyCoreAsync(request, cancellationToken)
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    public override string ToString() => "[legacy subject eraser]";

    private async Task<SubjectErasureReport> EraseLegacyCoreAsync(
        LegacySubjectErasureRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        DateTimeOffset started = clock.GetUtcNow();
        SubjectErasureReport Refuse(string code) =>
            SubjectErasureRun.Refused(request.ErasureId, started, clock, code);

        if (Scope(request, started) is not { } scope)
        {
            return Refuse(SubjectErasureErrors.InvalidRequest);
        }
        if (AuthenticationRules.IsCanonicalUserIdText(request.LegacyUserId))
        {
            return Refuse(SubjectErasureErrors.NotLegacy);
        }
        SubjectErasurePreflight preflight = await identity.PreflightAsync(
            scope,
            cancellationToken
        );
        if (preflight.Conflict)
        {
            return Refuse(SubjectErasureErrors.InvalidRequest);
        }
        if (!await ConfirmedAsync(request, cancellationToken))
        {
            return Refuse(SubjectErasureErrors.NotConfirmed);
        }
        LegacySubjectBinding binding = await identity.BindLegacyAsync(
            scope.Authority,
            scope.UserIdText,
            scope.AccountKey,
            request.TenantPartition,
            cancellationToken
        );
        switch (binding.Proof)
        {
            case LegacySubjectProof.IdentityMismatch:
            case LegacySubjectProof.TenantMismatch:
                return Refuse(SubjectErasureErrors.InvalidRequest);
            case LegacySubjectProof.NothingFound:
                return new(
                    scope.ErasureId,
                    SubjectErasureStatus.Completed,
                    started,
                    clock.GetUtcNow(),
                    []
                )
                {
                    TenantVerified = binding.TenantVerified,
                    PreviewTextsSkipped = scope.PreviewTextsSkipped,
                };
        }
        DecoyLookup lookup = await SubjectErasureRun.DecoyAsync(
            catalog,
            c =>
                c.FindAccountKeyFreshAsync(scope.AccountKey, cancellationToken),
            cancellationToken
        );
        if (lookup.Result == DecoyLookupResult.Unavailable)
        {
            return SubjectErasureRun.Unavailable(
                scope.ErasureId,
                started,
                clock
            ) with
            {
                TenantVerified = binding.TenantVerified,
                PreviewTextsSkipped = scope.PreviewTextsSkipped,
            };
        }
        bool decoy = lookup.Result == DecoyLookupResult.Decoy;
        if (decoy)
        {
            SubjectErasureRun.QueueDecoySignal(
                signals,
                clock,
                lookup.EntryId,
                scope.ErasureId
            );
        }
        if (
            SubjectErasureRun.WithoutDecoyTexts(catalog, scope)
            is not { } checkedScope
        )
        {
            return SubjectErasureRun.Unavailable(
                scope.ErasureId,
                started,
                clock
            ) with
            {
                TenantVerified = binding.TenantVerified,
                PreviewTextsSkipped = scope.PreviewTextsSkipped,
            };
        }
        scope = checkedScope with { Probe = decoy };
        SubjectErasureReport report = await new SubjectErasureRun(
            identity,
            _stages,
            clock
        ).RunAsync(
            scope,
            request.ActorKey,
            preflight,
            started,
            products: false,
            cancellationToken
        );
        return report with { TenantVerified = binding.TenantVerified };
    }

    private SubjectErasureScope? Scope(
        LegacySubjectErasureRequest request,
        DateTimeOffset now
    )
    {
        try
        {
            AuthenticationRules.ActorKey(request.ActorKey);
            string configured = authentication.Value.Authority;
            if (
                string.IsNullOrEmpty(configured)
                || !string.Equals(
                    request.Authority,
                    configured,
                    StringComparison.Ordinal
                )
                || request.ReplacementUserId == Guid.Empty
                || request.ErasureId == Guid.Empty
                || request.TenantPartition is { } partition
                    && !ValidPartition(partition)
            )
            {
                return null;
            }
            // Exact text: never trimmed, case-folded or parsed.
            string key = AuthenticationRules.LegacySubjectKey(
                request.Authority,
                request.LegacyUserId
            );
            return SubjectErasureInput.Texts(
                new SubjectErasureScope(
                    request.ErasureId,
                    request.Authority,
                    request.LegacyUserId,
                    key,
                    now
                ),
                request.Logins,
                request.MailAddresses,
                request.MailMarkerKeys,
                request.ActorKeys,
                request.PreviewTexts
            );
        }
        catch (Exception error)
            when (error is StrongAuthenticationException or ArgumentException)
        {
            return null;
        }
    }

    private async Task<bool> ConfirmedAsync(
        LegacySubjectErasureRequest request,
        CancellationToken cancellationToken
    )
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        timeout.CancelAfter(options.Value.GateTimeout);
        try
        {
            return await authorizer
                .ConfirmAsync(request, timeout.Token)
                .WaitAsync(timeout.Token);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            SubjectErasureRun.GateFailures.Add(1);
            return false;
        }
    }

    private static bool ValidPartition(string partition) =>
        partition.Length is >= 1 and <= 128
        && partition.All(c =>
            char.IsAsciiLetterLower(c)
            || char.IsAsciiDigit(c)
            || c is '.' or '_' or '-'
        );
}
