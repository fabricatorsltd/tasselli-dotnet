# Test your product with the Tasselli helpers

`Tasselli.Testing` has helpers for the tests of your product: the clock that
Tasselli's own tests move by hand, and facts and database names for a disposable
PostgreSQL or SQL Server. It is for test projects only. Never reference it from
code that you ship. It has no helper for deadlocks or retries, because that would
bring EF Core into every test project.

```xml
<PackageReference Include="Tasselli.Testing" Version="<version>" PrivateAssets="all" />
```

`PrivateAssets="all"` keeps the package out of the projects that reference your
test project. The package depends on `xunit.extensibility.core` 2.9.3 and on no
database provider. Use it with xunit 2.9.3. It does not work with xunit v3, which
has its own `FactAttribute`.

## Move the clock

`ManualClock` is a `TimeProvider`. Give it to the code under test, then move it:

```csharp
using Tasselli.Testing;
using Xunit;

public sealed class TrialTests
{
    [Fact]
    public void Trial_ends_after_fourteen_days()
    {
        var clock = new ManualClock();
        var trial = new Trial(clock);

        clock.Advance(TimeSpan.FromDays(14));

        Assert.True(trial.Ended);
    }
}
```

Without an argument the clock starts at 2026-11-18 12:00 UTC. Pass another start
to the constructor, or set `Now`. The clock always answers in UTC.

The clock changes only `GetUtcNow`. Timers, `Task.Delay` and `GetTimestamp` still
follow the real time.

## Test against a real database

Two environment variables name the test servers. Each one holds a connection
string whose login can create databases:

| Variable | Fact | Database |
| --- | --- | --- |
| `TASSELLI_TEST_POSTGRES` | `[PostgresFact]` | `TestDatabase.Postgres(prefix)` |
| `TASSELLI_TEST_SQLSERVER` | `[SqlServerFact]` | `TestDatabase.SqlServer(prefix)` |

When its variable is missing or empty, the test is skipped and the reason names
the variable. A skipped test is not a passed test: check the skipped count in the
CI job that has the server.

`TestDatabase` makes a unique name, such as `orders_` and 32 random digits, and
the connection string for it. It does not connect to the server. Your own
`DbContext` creates and drops the database, so a test touches only the database
with its own name:

```csharp
using Microsoft.EntityFrameworkCore;
using Tasselli.Testing;
using Xunit;

public sealed class OrderStoreTests : IAsyncLifetime
{
    private readonly AppDbContext _context = new(
        new DbContextOptionsBuilder<AppDbContext>()
            .UseNpgsql(TestDatabase.Postgres("orders").ConnectionString)
            .Options
    );

    public Task InitializeAsync() => _context.Database.EnsureCreatedAsync();

    public async Task DisposeAsync()
    {
        await _context.Database.EnsureDeletedAsync();
        await _context.DisposeAsync();
    }

    [PostgresFact]
    public async Task Order_is_stored()
    {
        _context.Orders.Add(new Order("A-1"));
        await _context.SaveChangesAsync();

        Assert.Equal(1, await _context.Orders.CountAsync());
    }
}
```

- Use `MigrateAsync` instead of `EnsureCreatedAsync` to test your migrations too.
- Every test in this class needs the server, so give each one `[PostgresFact]`.
  xunit creates the class for a plain `[Fact]`, and `TestDatabase.Postgres` throws
  when the variable is missing. It does the same for a class fixture, even when
  every test is skipped.
- Use a disposable server, never one with data you want to keep.
- A run that is stopped halfway leaves its database behind. Look for your prefix.
- The connection string can hold a password. Do not log it.
