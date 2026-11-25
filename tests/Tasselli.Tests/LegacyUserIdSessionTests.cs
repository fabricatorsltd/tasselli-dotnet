using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Xunit;

namespace Tasselli.Tests;

// Rows written before 0.29 may hold a user id that is not lowercase "D" Guid
// text. Revocation matches only that text, so such a row must never redeem,
// and a row that is no Guid at all must be refused, not crash the store.
public sealed class LegacyUserIdSessionTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(
        2026,
        11,
        25,
        9,
        0,
        0,
        TimeSpan.Zero
    );

    private static readonly Guid User = new(
        "0f8fad5b-d9cb-469f-a165-70867728950e"
    );

    private readonly UserSessionSqliteDatabase _database = new();

    public void Dispose() => _database.Dispose();

    [Theory]
    [InlineData("0F8FAD5B-D9CB-469F-A165-70867728950E")]
    [InlineData("{0f8fad5b-d9cb-469f-a165-70867728950e}")]
    [InlineData("legacy-user@example.test")]
    public async Task ALegacyRowIsRejectedAndNeverRotated(string storedUserId)
    {
        EfUserSessionStore<UserSessionContext> store = Store();
        string hash = new('a', 64);
        Assert.True(
            await store.TryAddAsync(
                new RefreshSessionRecord(
                    "s1",
                    User,
                    hash,
                    Guid.NewGuid(),
                    Now,
                    Now.AddDays(14)
                ),
                0
            )
        );
        await RewriteUserIdAsync(storedUserId);

        Assert.Equal(1, await store.RevokeAllAsync(User, Now.AddMinutes(1)));
        RefreshRedemption redemption = await store.TryRedeemAsync(
            hash,
            Now.AddMinutes(2)
        );

        Assert.Equal(RefreshRedemptionOutcome.Rejected, redemption.Outcome);
        Assert.Null(redemption.Session);
        using UserSessionContext context = _database.CreateContext();
        Assert.Null(
            await context
                .Sessions.AsNoTracking()
                .Where(row => row.Id == "s1")
                .Select(row => row.UsedUtc)
                .SingleAsync()
        );
    }

    private EfUserSessionStore<UserSessionContext> Store() =>
        new EfUserSessionStore<UserSessionContext>(
            _database.Factory,
            static context => context.Sessions,
            static context => context.Counters
        );

    // The 0.28 shape: the counter and the session keyed by the stored text.
    private async Task RewriteUserIdAsync(string storedUserId)
    {
        using UserSessionContext context = _database.CreateContext();
        await context.Database.ExecuteSqlRawAsync(
            "INSERT INTO \"UserSessionCounters\" (\"UserId\", \"Version\") VALUES ({0}, 0)",
            storedUserId
        );
        await context.Database.ExecuteSqlRawAsync(
            "UPDATE \"RefreshSessions\" SET \"UserId\" = {0} WHERE \"Id\" = 's1'",
            storedUserId
        );
    }
}
