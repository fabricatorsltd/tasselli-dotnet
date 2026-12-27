using Microsoft.EntityFrameworkCore;

namespace Tasselli.Infrastructure.Notifications;

// A database can compare two scopes as equal that differ only in case or in
// spaces at the end. A row of another scope is missing for a read, and stops a
// write that would change it.
internal static class NotificationScopes
{
    public static bool Same(string stored, string scope) =>
        string.Equals(stored, scope, StringComparison.Ordinal);

    public static void RequireOwn(string stored, string scope)
    {
        if (!Same(stored, scope))
        {
            throw new InvalidOperationException(
                "The database holds a notification row of a scope whose name differs only in letter case or trailing spaces, and compares the two as equal. Nothing was changed."
            );
        }
    }

    // For the rows of one key, where the database keeps at most one.
    public static async Task RequireOwnAsync(
        IQueryable<string> stored,
        string scope,
        CancellationToken cancellationToken
    )
    {
        if (await stored.FirstOrDefaultAsync(cancellationToken) is { } found)
        {
            RequireOwn(found, scope);
        }
    }
}
