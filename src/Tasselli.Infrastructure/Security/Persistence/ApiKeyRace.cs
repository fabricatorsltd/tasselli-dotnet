using System.Data.Common;
using System.Security.Cryptography;
using System.Transactions;

namespace Tasselli.Infrastructure.Security.Persistence;

internal static class ApiKeyRace
{
    // PostgreSQL reports a serialization failure or a deadlock, often only at the commit. The
    // transaction scope then wraps it, and an execution strategy does not look inside.
    // A transaction of the host is lost as a whole: only the host can repeat it.
    public static bool Lost(Exception? error)
    {
        if (Transaction.Current is not null)
        {
            return false;
        }

        for (; error is not null; error = error.InnerException)
        {
            if (error is DbException { SqlState: "40001" or "40P01" })
            {
                return true;
            }
        }

        return false;
    }

    // Random, or the ones that lost together would meet again.
    public static Task WaitAsync(int attempt, CancellationToken cancellationToken) =>
        Task.Delay(
            RandomNumberGenerator.GetInt32(1, Math.Min(20 << attempt, 500)),
            cancellationToken);
}
