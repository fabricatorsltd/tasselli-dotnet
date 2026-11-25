using Fabricators.Application.Security;
using Fabricators.Infrastructure.Security.Persistence;

namespace Fabricators.Foundation.Tests;

/// <summary>
/// The shipped adapter against a real SQLite database, held to the state-machine
/// contract and to the concurrency contract on top of it.
/// </summary>
public sealed class EfUserSessionStoreTests
    : ConcurrentUserSessionStoreContractTests,
        IDisposable
{
    private readonly UserSessionSqliteDatabase _database = new();

    protected override IUserSessionStore CreateStore() =>
        new EfUserSessionStore<UserSessionContext>(
            _database.Factory,
            static context => context.Sessions,
            static context => context.Counters
        );

    public void Dispose() => _database.Dispose();
}
