using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    : IAccessAuditMapping
    where TContext : DbContext
{
    internal const string AccessEvaluated = "Authentication.AccessEvaluated";
    internal const string NetworkZoneChanged =
        "Authentication.NetworkZoneChanged";
    internal const string AccessRuleChanged =
        "Authentication.AccessRuleChanged";
    internal const string SourceBlockAdded = "Authentication.SourceBlockAdded";
    internal const string SourceBlockRemoved =
        "Authentication.SourceBlockRemoved";
    internal const string StandingBlocksSnapshot =
        "Authentication.StandingBlocksSnapshot";
    internal const string RememberedFactorIssued =
        "Authentication.RememberedFactorIssued";
    internal const string RememberedFactorUsed =
        "Authentication.RememberedFactorUsed";
    internal const string RememberedFactorRejected =
        "Authentication.RememberedFactorRejected";
    internal const string RememberedFactorRevoked =
        "Authentication.RememberedFactorRevoked";

    /// <inheritdoc />
    public async Task RecordAccessEvaluatedAsync(
        string authority,
        AuthenticationSubject subject,
        AccessEvaluation evaluation,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(evaluation);
        AuthenticationRules.Text(authority, 128);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await AddAccessAuditAsync(
            context,
            AuthenticationRules.Hash(authority),
            AuthenticationRules.SubjectKey(subject),
            now,
            null,
            null,
            null,
            true,
            new AccessPolicyDetails(
                AccessAuditKinds.Evaluated,
                evaluation.Point,
                evaluation.Outcome,
                evaluation.Reason,
                evaluation.RuleId,
                evaluation.ZoneId,
                evaluation.TenantId,
                null,
                evaluation.Country,
                null,
                null,
                null,
                null,
                null
            ),
            null,
            cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
        await NotifyAccessAsync(context, cancellationToken);
    }

    // Reads the model only; no connection is opened.
    bool IAccessAuditMapping.MapsAccessAudit()
    {
        using TContext context = factory.CreateDbContext();
        return EfAccessChainSource<TContext>.MapsAccessDetails(context);
    }

    // Adds one conditional access event and its detail row to the context,
    // with its chain rows and, when withClient, its access context row. The
    // event code follows from the detail's kind. An hourly refusal row has no
    // subject: a null account key, withClient false, and the partition the
    // resolver gives a null subject. The change, when given, is stored and
    // hashed in its canonical (RFC 8785) form; it carries strings, booleans,
    // null, objects and arrays, never numbers. The caller saves; observers
    // run only through NotifyAccessPolicyAsync after the commit.
    internal Task<Guid> AddAccessAuditAsync(
        TContext context,
        string authorityHash,
        string? accountKey,
        DateTimeOffset now,
        Guid? sessionId,
        string? actorKey,
        string? selectedContext,
        bool withClient,
        AccessPolicyDetails details,
        IReadOnlyDictionary<string, object?>? change,
        CancellationToken cancellationToken
    ) =>
        AddAccessAuditAsync(
            context,
            Guid.NewGuid(),
            authorityHash,
            accountKey,
            now,
            sessionId,
            actorKey,
            selectedContext,
            withClient,
            details,
            change,
            cancellationToken
        );

    // The same with the audit row id chosen by the caller, as the hourly
    // refusal rows do so that a retried write can find its row.
    internal async Task<Guid> AddAccessAuditAsync(
        TContext context,
        Guid auditId,
        string authorityHash,
        string? accountKey,
        DateTimeOffset now,
        Guid? sessionId,
        string? actorKey,
        string? selectedContext,
        bool withClient,
        AccessPolicyDetails details,
        IReadOnlyDictionary<string, object?>? change,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(details);
        if (!EfAccessChainSource<TContext>.MapsAccessDetails(context))
        {
            throw new InvalidOperationException(
                "Apply AuthenticationAuditAccessConfiguration to the context."
            );
        }
        if (details.Change is not null)
        {
            throw new ArgumentException(
                "Pass the change separately; it is stored canonical.",
                nameof(details)
            );
        }
        string eventCode = AccessEventCode(details.Kind);
        AccessPolicyDetails stored = details with
        {
            Change = change is null ? null : CanonicalJson.Write(change),
        };
        var audit = new AuthenticationAuditRecord
        {
            Id = auditId,
            AuthorityHash = authorityHash,
            AccountKey = accountKey,
            EventCode = eventCode,
            OccurredUtcTicks = now.UtcTicks,
            ActorKey = actorKey,
        };
        await AddAuditAsync(
            context,
            audit,
            sessionId,
            withClient,
            selectedContext: selectedContext,
            access: stored,
            cancellationToken: cancellationToken
        );
        context.Add(
            new AuthenticationAuditAccessRecord
            {
                AuditId = audit.Id,
                Kind = stored.Kind,
                Point = stored.Point,
                Outcome = stored.Outcome,
                Reason = stored.Reason,
                RuleId = stored.RuleId,
                ZoneId = stored.ZoneId,
                TenantId = stored.TenantId,
                BlockId = stored.BlockId,
                Country = stored.Country,
                HourStartUtcTicks = stored.HourStartUtcTicks,
                HourEndUtcTicks = stored.HourEndUtcTicks,
                HitCount = stored.HitCount,
                OverflowCount = stored.OverflowCount,
                Change = stored.Change,
            }
        );
        return audit.Id;
    }

    // A new context from the factory in its own transaction under the
    // execution strategy; observers run after the commit.
    internal Task<TResult> AccessPolicyTransactionAsync<TResult>(
        Func<TContext, Task<TResult>> action,
        CancellationToken cancellationToken
    ) => SessionTransactionAsync(action, cancellationToken);

    // Call only after the context's writes committed.
    internal Task NotifyAccessPolicyAsync(
        TContext context,
        CancellationToken cancellationToken
    ) => NotifyAccessAsync(context, cancellationToken);

    internal static AccessPolicyDetails AccessDetails(
        AuthenticationAuditAccessRecord row
    ) =>
        new(
            row.Kind,
            row.Point,
            row.Outcome,
            row.Reason,
            row.RuleId,
            row.ZoneId,
            row.TenantId,
            row.BlockId,
            row.Country,
            row.HourStartUtcTicks,
            row.HourEndUtcTicks,
            row.HitCount,
            row.OverflowCount,
            row.Change
        );

    internal static string AccessEventCode(string kind) =>
        kind switch
        {
            AccessAuditKinds.Evaluated or AccessAuditKinds.RefusedHour =>
                AccessEvaluated,
            AccessAuditKinds.ZoneChanged => NetworkZoneChanged,
            AccessAuditKinds.RuleChanged => AccessRuleChanged,
            AccessAuditKinds.BlockAdded => SourceBlockAdded,
            AccessAuditKinds.BlockRemoved => SourceBlockRemoved,
            AccessAuditKinds.StandingSnapshot => StandingBlocksSnapshot,
            AccessAuditKinds.RememberedIssued => RememberedFactorIssued,
            AccessAuditKinds.RememberedUsed => RememberedFactorUsed,
            AccessAuditKinds.RememberedRejected => RememberedFactorRejected,
            AccessAuditKinds.RememberedRevoked => RememberedFactorRevoked,
            _ => throw new ArgumentOutOfRangeException(
                nameof(kind),
                "Unknown access audit kind."
            ),
        };
}

// The start check of a registration that writes access audit events: a
// sealed access event recomputes with its detail only where the detail table
// is mapped, so with the access chain on (the writing context maps it, or
// this host registers an access chain source) the writing context maps the
// chain tables and every access chain context maps the detail table.
internal static class AccessAuditMapping
{
    // Reads the models only; no connection is opened.
    internal static bool ChainMapsAccessDetails<TContext>(
        IServiceProvider provider
    )
        where TContext : DbContext
    {
        IAccessChainProbe[] probes =
        [
            .. provider
                .GetServices<IAuditChainSource>()
                .OfType<IAccessChainProbe>(),
        ];
        using TContext context = provider
            .GetRequiredService<IDbContextFactory<TContext>>()
            .CreateDbContext();
        bool mapped =
            context.Model.FindEntityType(typeof(AuthenticationAuditChainRecord))
            is not null;
        if (!mapped && probes.Length == 0)
        {
            return true;
        }
        return new[]
            {
                typeof(AuthenticationAuditRecord),
                typeof(AuthenticationAuditAccessRecord),
                typeof(AuthenticationAuditChainRecord),
                typeof(AccessPendingRecord),
                typeof(AccessSealRecord),
                typeof(AccessChainHeadRecord),
                typeof(AccessCheckpointRecord),
            }.All(type => context.Model.FindEntityType(type) is not null)
            && probes.All(probe => probe.MapsAccessDetails());
    }
}

// The event kinds of authentication_audit_access (RFC 0002, 0.34.0). The
// remembered factor kinds carry the zone id and, for a rejection, the reason.
internal static class AccessAuditKinds
{
    internal const string Evaluated = "evaluated";
    internal const string RefusedHour = "refused-hour";
    internal const string ZoneChanged = "zone-changed";
    internal const string RuleChanged = "rule-changed";
    internal const string BlockAdded = "block-added";
    internal const string BlockRemoved = "block-removed";
    internal const string StandingSnapshot = "standing-snapshot";
    internal const string RememberedIssued = "remembered-issued";
    internal const string RememberedUsed = "remembered-used";
    internal const string RememberedRejected = "remembered-rejected";
    internal const string RememberedRevoked = "remembered-revoked";
}
