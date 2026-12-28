using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy;

/// <summary>A tenant with a database of its own, as an ITenantDatabaseSource lists it.</summary>
/// <param name="TenantId">The tenant id, compared exactly: 1 to 128 characters, not blank and without control characters.</param>
/// <param name="Index">The index of its database, from 1. It never changes and is never given to another tenant, also not after this one is gone: unsubscribe tokens and audit partitions name it. Index 0 is the account database.</param>
public sealed record TenantDatabaseEntry(string TenantId, short Index)
{
    /// <summary>
    /// Whether the tenant is suspended: no mail, notification or webhook
    /// leaves its database and ITenantScope does not enter it, while erasure,
    /// sealing and retention go on.
    /// </summary>
    public bool Suspended { get; init; }
}

/// <summary>
/// The tenants of a host that keeps its own list and opens its own contexts,
/// for AddTasselliTenantDatabaseSource. The host answers these questions and
/// Tasselli keeps the rules of ITenantDatabaseRouter over the answers. It is a
/// singleton, called from several threads at the same time.
/// </summary>
public interface ITenantDatabaseSource
{
    /// <summary>
    /// Every tenant whose database is ready. Keep a suspended tenant in the
    /// list and set Suspended: an erasure, the sealer and the retention pass
    /// over a tenant that is missing, and no error says so. Leave out only a
    /// tenant whose database does not exist yet or anymore. Read the list anew
    /// at each call and throw when it cannot be read; never answer with a part
    /// of it. A read that takes more than 10 seconds counts as failed. No
    /// tenant is in scope. An entry that breaks a rule of
    /// TenantDatabaseEntry, or whose id differs from another one only in case
    /// or in trailing spaces, is left out and the others stay: its tenant is
    /// unavailable, and work over every database is not complete.
    /// </summary>
    ValueTask<IReadOnlyList<TenantDatabaseEntry>> ListAsync(
        CancellationToken cancellationToken
    );

    /// <summary>
    /// A new context on the database of the tenant, connected as the principal
    /// of the access role; never the application principal for another role,
    /// which Tasselli cannot see. It is not of the type of the account context.
    /// Throw to refuse: only this database stops, and the next pass asks
    /// again. Tasselli disposes the context, which releases what you attached
    /// to it; what was taken before a refusal is yours to release.
    /// </summary>
    ValueTask<DbContext> OpenAsync(
        TenantDatabaseEntry tenant,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// The tenant id of a context that your own code opened, such as the one
    /// of a request, so that Tasselli can write in its transaction; null for
    /// any other context. Read it from the context, without a query.
    /// </summary>
    string? TenantOf(DbContext context) => null;

    /// <summary>
    /// The tenant id of a product scope, such as the one of a notification or
    /// a webhook; null when the scope belongs to no tenant. By default the
    /// scope is the tenant id.
    /// </summary>
    string? TenantOfScope(string scope) => scope;
}
