using Microsoft.EntityFrameworkCore;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    where TContext : DbContext
{
    internal const string ProviderGrantStored =
        "Authentication.ProviderGrantStored";
    internal const string ProviderGrantRevoked =
        "Authentication.ProviderGrantRevoked";
    internal const string ProviderGrantRevocationFailed =
        "Authentication.ProviderGrantRevocationFailed";
    internal const string ProviderGrantAbandoned =
        "Authentication.ProviderGrantAbandoned";

    // Adds one code-only provider grant event to the context, chained when
    // the access chain is mapped; the caller saves. No client data: the
    // pruner writes most of these, and the rest belong to a login or an
    // erasure that has recorded its own.
    internal Task AddProviderGrantAuditAsync(
        TContext context,
        string authority,
        string? accountKey,
        string eventCode,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        AddAuditAsync(
            context,
            Audit(authority, accountKey, eventCode, now),
            withClient: false,
            cancellationToken: cancellationToken
        );

    // A new context from the factory in its own transaction under the
    // execution strategy; observers run after the commit.
    internal Task<TResult> ProviderGrantTransactionAsync<TResult>(
        Func<TContext, Task<TResult>> action,
        CancellationToken cancellationToken
    ) => SessionTransactionAsync(action, cancellationToken);
}
