using Microsoft.EntityFrameworkCore;
using Tasselli.Auditing;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    where TContext : DbContext
{
    internal const string ActionConfirmed = "Authentication.ActionConfirmed";
    internal const string ActionConfirmationLocked =
        "Authentication.ActionConfirmationLocked";
    internal const string ActionTicketConsumed =
        "Authentication.ActionTicketConsumed";
    internal const string ActionTicketRejected =
        "Authentication.ActionTicketRejected";

    // Adds one action confirmation event and its detail row to the context,
    // with its access context and chain rows. The confirmation tracks no
    // session row, so the session's selected context is passed for the chain
    // partition. The caller saves; observers run only through
    // NotifyActionAccessAsync after the commit, and only on a store built
    // with observers.
    internal async Task AddActionAuditAsync(
        TContext context,
        string authorityHash,
        string? accountKey,
        string eventCode,
        DateTimeOffset now,
        Guid? sessionId,
        string? actorKey,
        string? selectedContext,
        AccessActionDetails details,
        CancellationToken cancellationToken
    )
    {
        if (!EfAccessChainSource<TContext>.MapsActionDetails(context))
        {
            throw new InvalidOperationException(
                "Apply AuthenticationAuditActionConfiguration to the context."
            );
        }
        var audit = new AuthenticationAuditRecord
        {
            Id = Guid.NewGuid(),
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
            cancellationToken: cancellationToken,
            action: details,
            selectedContext: selectedContext
        );
        context.Add(
            new AuthenticationAuditActionRecord
            {
                AuditId = audit.Id,
                Action = details.Action,
                ResourceKind = details.ResourceKind,
                TargetDigests = details.TargetDigests,
                RequestDigest = details.RequestDigest,
                StateDigest = details.StateDigest,
                OperationDigest = details.OperationDigest,
                Method = details.Method,
            }
        );
    }

    // A new context from the factory in its own transaction under the
    // execution strategy; observers run after the commit.
    internal Task<TResult> ActionTransactionAsync<TResult>(
        Func<TContext, Task<TResult>> action,
        CancellationToken cancellationToken
    ) => SessionTransactionAsync(action, cancellationToken);

    // Call only after the context's writes committed.
    internal Task NotifyActionAccessAsync(
        TContext context,
        CancellationToken cancellationToken
    ) => NotifyAccessAsync(context, cancellationToken);

    internal static AccessActionDetails ActionDetails(
        AuthenticationAuditActionRecord row
    ) =>
        new(
            row.Action,
            row.ResourceKind,
            row.TargetDigests,
            row.RequestDigest,
            row.StateDigest,
            row.OperationDigest,
            row.Method
        );
}
