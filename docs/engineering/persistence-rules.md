# Persistence rules for Foundation packages

## No hand-written SQL (FAB0002)

Packages under `src/` reach the database only through EF Core: LINQ queries,
`ExecuteUpdate`/`ExecuteDelete`, `SaveChanges`, transactions and savepoints.
They never build or send SQL text, so every store works on any relational
provider the consumer selects and no identifier or value is ever concatenated
into a statement.

`scripts/verify.sh verify` fails when a file under `src/` uses `FromSql*`,
`ExecuteSql*`, `SqlQuery*`, `CreateCommand`, `CommandText`, a provider command
type (`SqlCommand`, `NpgsqlCommand`, `SqliteCommand`, `MySqlCommand`,
`OracleCommand`) or `DbCommand` other than as a parameter. EF interceptor
overrides receive a `DbCommand` parameter and may read timing, never its text.
Model APIs that take SQL text are rejected as well: `ToSqlQuery`,
`HasCheckConstraint`, `ToFunction`, `HasDefaultValueSql` and
`HasComputedColumnSql` with arguments, and `HasFilter` with anything but
`null`. `HasFilter(null)` stays allowed because it only removes the filter SQL
Server adds to unique indexes on nullable columns. The check is line-based, so
keep the `null` argument on the same line as `HasFilter`. Comment lines are
ignored. Tests and build fixtures may use raw SQL.

## Mappings and migrations

Stores ship `IEntityTypeConfiguration` classes with an optional schema and
snake_case table names, and store instants as UTC ticks. Consumers apply the
mappings and generate their own migrations; Foundation ships none. Each store's
guide names the providers it runs against in tests.

| Store | Package | SQLite and PostgreSQL | SQL Server |
| --- | --- | --- | --- |
| `EfOneTimeIntentStore` | Authentication.EntityFrameworkCore | Run in tests | DDL checked, no live server |
| `EfActionLimiter` | Authentication.EntityFrameworkCore | Run in tests, with concurrency | DDL checked, no live server |
| `EfMailTemplateStore` | Infrastructure | Run in tests | DDL and commands checked, no live server |
| `EfMailOutbox`, `MailOutboxDispatcher` and markers | Infrastructure | Run in tests; PostgreSQL also with concurrent dispatchers | DDL and commands checked, no live server |
| `EfMailDeliveryLog` | Infrastructure | Run in tests | DDL, commands and an existing-table mapping checked, no live server |
| `EfMailPreviewStore` | Infrastructure | SQLite in tests | DDL checked, no live server |
| Password store (`EfStrongAuthenticationStore` password operations) and `EfAuthenticationAttemptLimiter` | Authentication.EntityFrameworkCore | Run in tests; PostgreSQL also with concurrent logins, writes and an account-row race | DDL checked, no live server |
| `EfDecoyRegistryStore` (64 sealed shards, compare-and-swap on `Version`) | Detection.EntityFrameworkCore | Run in tests; PostgreSQL also with two provisioners racing a shard | DDL checked, no live server |
| `EfSignalStore`, `SignalRetentionService` and `EfSecuritySignalEraser` over `security_signals` and `security_alert_markers` | Detection.EntityFrameworkCore | Run in tests; PostgreSQL also with concurrent flushes and the flood test | DDL checked, no live server |
| `SecurityAlertDispatcher` over `security_alert_deliveries` | Detection.EntityFrameworkCore | Run in tests; PostgreSQL also with two concurrent dispatchers | DDL checked, no live server |
| `DecoySweep` (reads `authentication_audit` in chunks of 1,000 account keys) and the `Contains` exclusion lists of `IDecoyCatalog` | Detection.EntityFrameworkCore | Run in tests | Parameter count proven below 2,100 from `ToQueryString()`, no live server |

<!-- TODO(integration): confirm every row above against the WP-14 report (provider matrix, PostgreSQL concurrency, SQL Server parameter count). -->
