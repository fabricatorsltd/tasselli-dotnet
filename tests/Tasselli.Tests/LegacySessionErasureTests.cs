using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Erasure;
using Tasselli.Infrastructure.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Xunit;

namespace Tasselli.Tests;

// The legacy token session stage of the subject erasure (design 3.5): the
// sessions and then the counter of the named user id go, other users stay.
public sealed class LegacySessionErasureTests : IDisposable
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

    private static readonly Guid Other = new(
        "7c9e6679-7425-40de-944b-e07fc1f90ae7"
    );

    private readonly UserSessionSqliteDatabase _database = new();

    public void Dispose() => _database.Dispose();

    [Fact]
    public async Task TheNamedUsersSessionsAndCounterAreDeleted()
    {
        await SeedAsync();
        var erasure = new EfLegacySessionErasure<UserSessionContext>(
            _database.Factory
        );

        ImmutableArray<SubjectErasureStoreReport> probe =
            await erasure.EraseAsync(
                Scope(User) with
                {
                    Probe = true,
                },
                default
            );
        Assert.All(probe, store => Assert.Equal(0, store.Deleted));
        Assert.Equal(3, await CountAsync());

        ImmutableArray<SubjectErasureStoreReport> report =
            await erasure.EraseAsync(Scope(User), default);

        Assert.Equal(
            2,
            report.Single(s => s.Store == "RefreshSessions").Deleted
        );
        Assert.Equal(
            1,
            report.Single(s => s.Store == "UserSessionCounters").Deleted
        );
        await using UserSessionContext context = _database.CreateContext();
        Assert.False(await context.Sessions.AnyAsync(s => s.UserId == User));
        Assert.False(await context.Counters.AnyAsync(c => c.UserId == User));
        Assert.True(await context.Sessions.AnyAsync(s => s.UserId == Other));
        Assert.True(await context.Counters.AnyAsync(c => c.UserId == Other));

        ImmutableArray<SubjectErasureStoreReport> again =
            await erasure.EraseAsync(Scope(User), default);
        Assert.All(again, store => Assert.Equal(0, store.Deleted));
        ImmutableArray<SubjectErasureStoreReport> unnamed =
            await erasure.EraseAsync(Scope(null), default);
        Assert.All(unnamed, store =>
            Assert.Equal(SubjectErasureOutcome.Done, store.Outcome)
        );
        Assert.Equal(1, await CountAsync());
    }

    private static SubjectErasureScope Scope(Guid? legacy) =>
        new(
            Guid.NewGuid(),
            "cloud",
            User.ToString("D"),
            new string('a', 64),
            Now
        )
        {
            LegacyTokenUserId = legacy,
        };

    private async Task SeedAsync()
    {
        var store = new EfUserSessionStore<UserSessionContext>(
            _database.Factory,
            context => context.Sessions,
            context => context.Counters
        );
        foreach (
            (string id, Guid user) in new[]
            {
                ("s1", User),
                ("s2", User),
                ("s3", Other),
            }
        )
        {
            Assert.True(
                await store.TryAddAsync(
                    new RefreshSessionRecord(
                        id,
                        user,
                        AuthenticationHash(id),
                        Guid.NewGuid(),
                        Now,
                        Now.AddDays(14)
                    ),
                    0
                )
            );
        }
    }

    private async Task<int> CountAsync()
    {
        await using UserSessionContext context = _database.CreateContext();
        return await context.Sessions.CountAsync();
    }

    private static string AuthenticationHash(string id) => new(id[^1], 64);
}
