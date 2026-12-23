using System.Data.Common;
using Microsoft.EntityFrameworkCore;

namespace Tasselli.Detection.EntityFrameworkCore;

internal static class StoreFailure
{
    // A driver error, a failed save, or either as the default execution
    // strategy wraps it when it is transient, such as a SQL Server deadlock.
    public static bool Is(Exception error) =>
        error is DbException or DbUpdateException
        || error
            is InvalidOperationException
            {
                InnerException: DbException
                    or DbUpdateException
                    or TimeoutException
            };
}
