using Microsoft.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// SQL Server keeps the isolation level of the last transaction on a pooled
// connection.
internal static class PooledIsolation
{
    public const short ReadCommitted = 2;

    // The level of every connection the pool gives out: more are held at once
    // than a sequential test ever opened.
    public static async Task<short[]> LevelsAsync(Func<DbContext> open)
    {
        List<DbContext> held = [];
        try
        {
            List<short> levels = [];
            for (int index = 0; index < 6; index++)
            {
                DbContext context = open();
                held.Add(context);
                await context.Database.OpenConnectionAsync();
                levels.Add(
                    await context
                        .Database.SqlQueryRaw<short>(
                            "SELECT transaction_isolation_level AS Value FROM sys.dm_exec_sessions WHERE session_id = @@SPID"
                        )
                        .SingleAsync()
                );
            }
            return [.. levels];
        }
        finally
        {
            foreach (DbContext context in held)
            {
                await context.DisposeAsync();
            }
        }
    }
}
