# Persistence rules for Tasselli packages

## No hand-written SQL (TAS0002)

Packages under `src/` reach the database only through EF Core: LINQ queries,
`ExecuteUpdate`/`ExecuteDelete`, `SaveChanges`, transactions and savepoints.
They never build or send SQL text, so every store works on any relational
provider the consumer selects and no identifier or value is ever concatenated
into a statement.

`scripts/verify.sh verify` fails when a file under `src/` uses `FromSql*`,
`ExecuteSql*`, `SqlQuery*`, `CreateCommand`, `CommandText`, a provider command
type (`SqlCommand`, `NpgsqlCommand`, `SqliteCommand`, `MySqlCommand`,
`OracleCommand`) or `DbCommand` other than as a parameter or an override
return type. EF interceptor overrides receive and return a `DbCommand` and may
read timing, never its text.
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
mappings and generate their own migrations; Tasselli ships none. Each store's
guide names the providers it runs against in tests. The `Category=Postgres`
suites also run against a live SQL Server 2022 (see the [capability
status](../feature-status.md#sql-server-verification)); a row that says "live
SQL Server" below means those tests cover it.

| Store | Package | SQLite and PostgreSQL | SQL Server |
| --- | --- | --- | --- |
| `EfOneTimeIntentStore` | Authentication.EntityFrameworkCore | Run in tests | DDL checked, run live on SQL Server 2022 |
| `EfActionLimiter` | Authentication.EntityFrameworkCore | Run in tests, with concurrency | DDL checked, run live on SQL Server 2022 |
| `EfActionConfirmationStore` and the action audit detail | Authentication.EntityFrameworkCore | Run in tests, with concurrent consumes (exactly one wins), the caller's transaction and its rollback | DDL checked, not yet run live |
| The access audit detail and its source side table (`authentication_audit_access`, `authentication_audit_access_sources`) | Authentication.EntityFrameworkCore | Run in tests: sealed, exported and verified, backfilled, a row with no subject, the side table outside the hash | DDL checked, not yet run live |
| `EfAccessPolicyStore`, the tenant policy cache and the runtime block refresher (`authentication_network_zones`, `authentication_access_rules`) | Authentication.EntityFrameworkCore | Run in tests: every write validated against the whole stored set under a per-scope claim, concurrent writers at the 16-zone and 256-block limits, audit in the same transaction, the zone source hash under its version guard, the `:settings` row written only while a tenant accepts relaxations, subject erasure of the block author | DDL checked, not yet run live |
| `EfRememberedFactorStore` (`authentication_remembered_factors`) and the remembered factor audit kinds in `authentication_audit_access` | Authentication.EntityFrameworkCore | Run in tests: the cap enforced under the account claim with concurrent issues, a revocation that commits first winning over a use, revoke all, the purge 30 days after expiry or revocation, subject erasure, audit rows sealed and verified in the access chain | DDL checked, run live on SQL Server 2022 |
| `EfOidcLoginIntentStore`, `EfExternalLoginIntentStore` | Authentication.EntityFrameworkCore | Run in tests, with concurrent consumers; PostgreSQL also from two store instances | DDL checked, run live on SQL Server 2022 |
| `EfMailTemplateStore` | Infrastructure | Run in tests | DDL and commands checked, run live on SQL Server 2022 |
| `EfMailOutbox`, `MailOutboxDispatcher` and markers | Infrastructure | Run in tests; PostgreSQL also with concurrent dispatchers | DDL and commands checked, run live on SQL Server 2022 |
| `MailOutboxTenantDispatcher` and `ITenantMailOutbox` | Infrastructure | Run in tests over several SQLite databases: one batch per pass, pauses per database and sender, the database index passed on; PostgreSQL also with two nodes sharing one tenant database without double sends | Run live on SQL Server 2022 |
| `TenantMailErasure` | Infrastructure | Run in tests: one report entry per database, a failing database reported and the next one still run; PostgreSQL also over several databases | Run live on SQL Server 2022 |
| `EfMailDeliveryLog` | Infrastructure | Run in tests | DDL, commands and an existing-table mapping checked, no live server |
| `EfMailPreviewStore` | Infrastructure | SQLite in tests | DDL checked, no live server |
| Password store (`EfStrongAuthenticationStore` password operations) and `EfAuthenticationAttemptLimiter` | Authentication.EntityFrameworkCore | Run in tests; PostgreSQL also with concurrent logins, writes and an account-row race | DDL checked, run live on SQL Server 2022 |
| Device keys in `EfStrongAuthenticationStore` (`DeviceKeyCount` on `authentication_accounts`, `device-key:` rows in `authentication_credentials`) | Authentication.EntityFrameworkCore | Run in tests: the payload round trip and a payload from 0.35.0, the summary column with its backfill and clear, one account per public key under concurrent enrollment, the cap with two enrollments racing, the extra audit rows of a commit sealed in the access chain, subject erasure | Run live on SQL Server 2022 |
| `EfDecoyRegistryStore` | Detection.EntityFrameworkCore | Run in tests; PostgreSQL also with concurrent first starts, writers racing one shard CAS and two provisioner nodes | DDL and the CAS command checked, run live on SQL Server 2022 |
| `EfSignalStore`, signal flush and markers | Detection.EntityFrameworkCore | Run in tests; PostgreSQL also with two and four concurrent stores on the same counter rows and a 10,000-signal flood | DDL checked; `Contains` parameter counts checked against the padded size; run live on SQL Server 2022 |
| `SecurityAlertDispatcher` | Detection.EntityFrameworkCore | Run in tests; PostgreSQL also with two concurrent dispatchers (no row delivered twice) | DDL and the claim command checked, run live on SQL Server 2022 |
| `SignalRetentionService`, `EfSecuritySignalEraser`, `DecoySweep` | Detection.EntityFrameworkCore | Run in tests, including key lists beyond one batch and 1,000-key chunks | DDL and command parameter counts checked (at most 1,003 against the 2,100 limit), run live on SQL Server 2022 |
| `EfNotificationWriter` and `EfNotificationInbox` | Infrastructure | Run in tests; PostgreSQL also with concurrent publications of one source key, a 256-group visibility predicate and the merged cursor of two stores | DDL checked without filtered indexes; the group predicate checked against the parameter limit; run live on SQL Server 2022 |
| `NotificationDispatcher` (claims, mail fan-out, digests, retention) | Infrastructure | Run in tests; PostgreSQL also with two dispatchers that claim each delivery once, two fan-outs racing one digest insert and a digest attach while dispatchers claim | Run live on SQL Server 2022; a digest ends by primary key because a filtered statement deadlocked there |
| `EfNotificationUnsubscriber` and the unsubscribe targets | Infrastructure | Run in tests; PostgreSQL also with both content types, the issued-before rules and the one-write-per-batch target rule | Run live on SQL Server 2022 |
| `EfNotificationErasure` | Infrastructure | Run in tests; PostgreSQL also with a failing database, a rerun and the redaction of rows the subject wrote | Run live on SQL Server 2022 |
| `EfProviderGrantStore`, its erasure participant and the pruner pass (`provider_grants`) | Authentication.EntityFrameworkCore | Run in tests: two clients of one account give two rows, a replacement keeps the binding, unbound and unlink rows revoked on a retry schedule that ends in abandonment, two nodes claiming one row once, an expired claim picked up again, an erasure that leaves a partial run and finishes on a rerun, an unreadable row deleted by the erasure only; PostgreSQL also with 12 concurrent first logins of one account from two nodes (one row), 12 concurrent replacements of one grant, and logins and refreshes racing the pruner delete of the row | DDL checked (a 896-byte unique key, no filter, no foreign key); run live on SQL Server 2022, where a login or a replacement locks the row by primary key, the order a delete by id takes |
| `EfPresenceStore` (`presence_entries`) | Infrastructure | Run in tests: every store operation, a failing database answering `Presence.Unavailable`; PostgreSQL also with concurrent beats of one client from two store instances (one row, the loser coalesced), concurrent joins at the session cap and two concurrent sweeps | DDL checked without filtered indexes, run live on SQL Server 2022 |
| `EfUsageStore` (`usage_entries`, `usage_opt_outs`), `UsageSweep` and `EfUsageErasure` | Infrastructure | Run in tests: every contract scenario (record, coalesce, rank order against the direct sum, impersonation, opt-out and opt-in, resolver failures, hidden-item steps, forget, item and tenant removal, cap eviction, sweep, rank rebuild, ids that differ only in case kept apart with one tie order) on the memory store, SQLite and the test server; PostgreSQL also with concurrent inserts and conditional updates of one key from two store instances (one row, one winner), concurrent inserts at the cap, two concurrent sweeps (each row deleted once), a 520-subject sweep with the most parameters of any statement measured, a 1,040-subject tenant removal, a failing database answering `Usage.Unavailable`, and the erasure through the real `SubjectEraser` (rows and flag deleted, `RerunAfter`, a decoy run that writes nothing, the Product stage after a stopped participant) | DDL checked without filtered indexes; run live on SQL Server 2022 |
| `EfWebhookWriter`, `EfWebhookPublisher`, the dispatcher fan-out and its lease (`webhook_messages`, `webhook_message_subjects`) | Webhooks.EntityFrameworkCore | Run in tests: the source key unique per scope and compared by its hex hash, so case counts, a rollback leaving nothing, racing publishers (one row), a payload that does not open on another row or database, two dispatchers fanning a message out once, an expired lease taken over, no duplicate delivery after a repeat | Run live on SQL Server 2022 |
| `WebhookWorker` claims, delivery marks, pause, in-flight caps and round-robin, maintenance and retention (`webhook_deliveries`, `webhook_attempts`) | Webhooks.EntityFrameworkCore | Run in tests: each attempt class, Retry-After against the delay and its cap, the 410 streak over an hour, a stored pause that holds the pending rows without writing them and grows with the failures in a row of the subscription, the attempts in flight together counted once, an endpoint that refuses some events and still gets the others, four rows per scope and two per subscription with a scope of 1,000 rows next to a scope of 10, 120 scopes served within one round and 50 scopes at their cap that take no place, two dispatchers sending each delivery once, auto-disable at ten failures, retention keeping waiting deliveries; on the test server also a disable by the host racing an enable by a person, two deliveries disabling at once (one notice), a collapse racing a pause, a URL change, a removal and a second collapse of the same rows, and a confirmation racing a URL change, a disable and an enable | Run live on SQL Server 2022; the subscription row is locked before the delivery row in every mark, and a multi-row end of rows runs by primary key in pages, because a filtered multi-row statement deadlocked |
| `EfWebhookSubscriptions` (`webhook_subscriptions`, `webhook_secrets`) | Webhooks.EntityFrameworkCore | Run in tests: every operation keyed by scope, stale versions and two racing writers (one wins), the URL change ending pending and leased deliveries, rotation with overlap, two racing expiries of the two live secrets (one refused, one live left) and two racing rotations at two live (one refused), recovery with the 10,000 cap, a recovery committing per batch while another scope is claimed and sent, a recovery batch rerun after a concurrent insert hit the unique key | Run live on SQL Server 2022; secret changes, delete, purge and recovery batches lock the subscription row first with a no-op update |
| `WebhookQueueSampler`, which only reads (`webhook_messages`, `webhook_deliveries`, `webhook_subscriptions`) | Webhooks.EntityFrameworkCore | Run in tests on SQLite and the test server: due, later, leased and expired leases, a paused subscription, the count limit and two databases with one failing; the query plans, which search the state indexes, on SQLite only | Run in the same tests |
| `EfWebhookReceiptStore` and its hourly purge (`webhook_receipts`) | Webhooks.EntityFrameworkCore | Run in tests on SQLite and the test server: claim, complete and a processed duplicate, a live lease in progress and a release that lets the retry run, an ended lease reclaimed with the late complete and release changing nothing, a receipt past its window claimed again, partitions, receivers and ids that differ only in case kept apart by the hex key hash, eight concurrent claims of one key (one lease), the longest key, the purge deleting expired rows only; the receiver filter end to end on the same providers | DDL checked (a 64-character `varchar` primary key, no filter, no foreign key, no `nvarchar`), run live on SQL Server 2022 |
| `EfWebhookErasure` | Webhooks.EntityFrameworkCore | Run in tests over two databases: the subject's messages deleted with deliveries and attempts, others kept, authors redacted, a probe writing nothing, a rerun changing nothing, a failing database reported and the next one run | Run live on SQL Server 2022 |

The notification store follows the same rules. Its digest target stores an
empty type instead of null, so that the unique index needs no filter and
PostgreSQL and SQL Server agree. Retention differs by table family: the
unsubscribe targets, the digests and the delivery rows each have their own
purge, and the subject erasure deletes or redacts every row of a subject by its
account key (see the [notification guide](../content/notifications.md#erasure)).
