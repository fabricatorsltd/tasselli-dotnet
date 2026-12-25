# RFC 0032: Audit verification in the background

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-25
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/66
- Tracking issue: [#67](https://github.com/fabricatorsltd/tasselli-dotnet/issues/67)
- Supersedes: None
- Superseded by: None

## Summary

The verification of a very long audit chain is started with a request that answers `202 Accepted` at
once. A worker does it, and the person who started it reads the report later. It covers the
verification only. The export needs no 202: it already streams with constant memory, and through the
SvelteKit Kit it works with the downloads of [RFC 0028](0028-files-through-the-bff.md).

It is opt-in, and smaller logs do not need it: a million entries take about 20 seconds, calculated
from the figures below. The synchronous route stays as it is.

## Motivation

`POST /audit/{stream}/verify` reads the whole range and then answers. Measured on a Mac mini with
200,000 entries of 1,956 bytes (373 MiB), with linear growth:

| | PostgreSQL | SQL Server |
| --- | --- | --- |
| Verification, 200,000 entries | 3.3 s | 3.9 s |
| Verification, 10 million entries (calculated) | 2 min 45 s | 3 min 15 s |

Everything between the page and the host waits that long for the first byte. nginx allows [60
seconds](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_read_timeout) by default,
about three million entries here. The Kit allows 30 seconds, or up to 10 minutes on a route that says
so: with the proxy raised as well, about 30 million entries. A person who closes the page loses the
work.

## Guide-level explanation

If your largest chain is verified within the time limits in front of your host, use the synchronous
route. Otherwise add three calls to a host that already verifies:

```csharp
modelBuilder.ApplyTasselliAuditVerifications("audit");   // then generate your migration
builder.Services.AddTasselliAuditVerifications<IdentityDbContext>();
app.MapTasselliAuditVerifications(options =>
{
    options.VerifyPermission = "audit.verify";
    options.RequireStepUp = routes => routes.RequireTasselliAssurance(
        AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5));
});
```

The page starts it, with the same optional body as on the synchronous route:

```http
POST /audit/records/verifications?partition=default

HTTP/1.1 202 Accepted
Location: /audit/records/verifications/0b0e7c52-5d0c-4a55-8a35-2f6f7f0f3c1d?partition=default
Retry-After: 5

{ "id": "0b0e7c52-5d0c-4a55-8a35-2f6f7f0f3c1d", "state": "waiting", "createdAt": "2026-12-25T10:00:00Z" }
```

It asks that address again after `Retry-After` until `state` is `done`, and finds the `report` there
for 24 hours. `done` means that the check ended, not that the chain is valid. Keep the id in the
address of your page: there is no list, so a person who comes back needs it to find the report.

## Reference-level explanation

### Public surface

- `Tasselli.Auditing.EntityFrameworkCore`: `ApplyTasselliAuditVerifications(schema)` and
  `AddTasselliAuditVerifications<TContext>(configure)`. `TContext` is the context that records the
  audit inspections.
- `Tasselli.Auditing.AspNetCore`: `MapTasselliAuditVerifications(configure)` with `Prefix` (`/audit`),
  `VerifyPermission` and `RequireStepUp`. The last two are required.
- `Tasselli.Auditing`: a small interface between the two, with start, find and delete, for this only.
  `AuditVerificationOptions` (`AuditChainVerifier.cs`) gains the number of issues to keep, unset by
  default, and the report gains `issueCounts`, the number of each kind.
- The host does not start without the table, `AddTasselliAuditExport` or an
  `IAuditInspectionRecorder`.

| Option | Default | Limits |
| --- | --- | --- |
| `Execute`: this process does the work | `true` | |
| `MaximumDuration` of one attempt | 1 hour | 1 minute to 12 hours |
| `Retention`, from the start, and again from each attempt and the end | 24 hours | `MaximumDuration` to 7 days |

### Routes

All are under `{prefix}/{stream}/verifications`, take `?partition=` for the permission binder, need
`VerifyPermission` and answer with `Cache-Control: no-store`.

| Route | Step-up | Answer |
| --- | --- | --- |
| `POST` | Yes, as on the synchronous route | 202 with the status |
| `GET /{id}` | No | 200 with the status, and the report when `done` |
| `DELETE /{id}` | No | 204. The row goes, finished or not |

- **Only the person who started it** can read or delete it: the person whom the audit event names,
  with the same impersonated account if there is one. A start without a known person is 403. An id
  that is unknown, expired, or of another person or chain is 404.
- **States:** `waiting`, `running`, `done` and `failed`. A failed one is a 200 with an `error`,
  `Audit.VerificationTimedOut` or `Audit.VerificationFailed`, and says nothing about the chain.
- **`Retry-After`** comes with the 202 and with each `GET` until the end.
- **What the synchronous route refuses**, such as an unknown stream or a bad range, is refused at the
  start in the same way. A body over 256 KB is 413.
- **The id is in the body too**, because the Kit removes a `Location` that leads to the backend.

### Starting twice, and limits

**One verification for each person at a time.** While it waits or runs, the same chain and body give
the same one back, with 202. Another one is 429 `Audit.VerificationBusy` with `Retry-After` and the id
of the active one, so a person who lost it can still delete it. There is no limit for the whole host:
the people of one tenant could then stop everybody else.

A unique column holds a hash of the person and of the impersonated account while the row is active,
and the id of the row after that. So two starts at the same moment give one row, without a filtered
index. A start first deletes the expired rows of this person and all but the ten newest finished ones,
so nobody can pile them up. `Idempotency-Key` is not used: a start that is repeated after the end only
reads the chain again.

### The worker

It follows `SecurityAlertDispatcher` in `src/Tasselli.Detection.EntityFrameworkCore`: a claim with a
conditional update, a lease, and a lease token on every later write. Each process runs one
verification at a time, the oldest first.

| Case | What happens |
| --- | --- |
| Two nodes | One claim wins. The lease lasts 2 minutes, and a timer renews it every 30 seconds |
| A node dies, or an attempt throws | After a minute a new attempt starts from the beginning. After 3 attempts: `failed` |
| An attempt reaches `MaximumDuration` | `failed` at once, because another one would take as long |
| A normal restart | The worker stops and gives the row back. The attempt does not count |
| No process has `Execute` | The row stays `waiting` until it expires, and is never claimed after that. A process with `Execute` off logs that at start |
| `DELETE` while it runs | The worker finds no row at its next renewal and stops |
| A suspended tenant | Its own requests are refused, as everywhere. The work goes on, as sealing does: it only reads |

The worker opens the chain through `IAuditChainSources`, so it reaches every database, and needs the
keys of `AddTasselliAuditExport`. With row policies its login must see every chain, because it has no
tenant of a request ([audit guide](../content/audit-trail.md#row-level-security)). A login that sees
one tenant finds the other chains empty, and their report says `Unauthenticated`. If the web process
has no such login, set `Execute = false` there and run the worker in another process.

### What the report means

- **The chain grew.** Without `toSequence`, entries sealed during the walk are checked too, and the
  newest can be `Unauthenticated` until the next checkpoint, as today. For a fixed range, send the
  sequence of a checkpoint; the list in [RFC 0026](0026-audit-status-webhook-groups-queued-traces.md)
  shows the last one.
- **Old entries were retired** during the walk. The worker compares the retirement of the chain at the
  start and at the end. If it changed, there is no report yet and the next attempt begins. Only a
  report that is kept counts in the metric of failed verifications.
- **Many issues.** The stored report has the first 1,000 issues, about 100 KB, and `issueCounts`, so
  none is hidden.

### Audit

One `Audit.Verified`, as on the synchronous route, written after the walk and before the report is
stored. The worker renews its lease just before. If the event cannot be written, the attempt fails and
there is no report. A crash between the two writes, or a lease or row lost at that moment, can leave
one event more. It has no client data, because the worker has no request. Start, reading and `DELETE`
write nothing: the event already names the only person who can read the report.

### Persistence

One table, `audit_verifications`, with the input and the report in the row. EF Core only, on
PostgreSQL, SQL Server and SQLite ([rules](../engineering/persistence-rules.md)). It is beside the
audit inspections also with a database for each tenant: `Audit.Verified` already names the same person
and chain there, and one worker then reads one table. A report adds entry ids to what that database
holds.

- **Personal data:** the keys of the person and of the impersonated account, and the chain id, which
  can name a tenant. The report has sequences and entry ids, and no value of an entry. The input is
  stored without the external receipts of its checkpoints, and cleared at the end.
- **Deletion:** `GET` compares the time itself, and the worker deletes expired rows. Subject erasure
  gets a participant that deletes the rows where the subject, or an actor key of the request, is the
  person or the impersonated account.

### Compatibility, tests and delivery

A host that calls none of this sees no table, route, worker or log line. It ships as one change, with
a section in `audit-trail.md`. Tests, on all three databases where they store: the same report as on
the synchronous route, each row of the worker table, a late worker that tries to finish, starts at the
same moment, a chain that grows or is retired during the walk, a failed audit event, 1,001 issues,
each refusal of the routes, an expired row, erasure, and not registered.

## Security considerations

| Threat | Control |
| --- | --- |
| Somebody else has the id | Permission, person and chain are checked at every read |
| A stolen session | It cannot start one without the step-up. It can read the counts, sequences and entry ids of a report of this person until it expires |
| Load by repeated starts | One active row for each person, one run at a time for each process, a limit on the body, a time limit |
| A changed report in the table | Whoever can write there can change it, so it is no proof. For a proof, verify an export with `tasselli-audit` |

An anonymous caller gets 401. When the database fails, a start fails. Logs have the id, the state and
the duration, and no person or chain.

## Drawbacks

A table, a worker and a cleanup that few logs are large enough to need. A person with many long chains
starts them one after the other.

## Rationale and alternatives

- **Raise the time limits.** Right for a few minutes, if the host controls every proxy. A person who
  closes the page still loses the work.
- **Verify in ranges**, or **on a schedule from your own code.** Both work today. With ranges the page
  joins the verdicts; a schedule does not answer a person who asks now.
- **A general framework for long operations.** Much larger, and drawn from one use.

## Prior art

- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#section-15.3.3) asks a 202 to point to a status
  monitor. The [request-reply
  pattern](https://learn.microsoft.com/azure/architecture/patterns/async-request-reply) of Azure adds
  `Location`, `Retry-After` and `DELETE`. Its failed work answers 4xx; here the status is a 200.
- [Idempotency-Key](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/09/), a
  draft, is for requests that must not run twice. This one may.

## Unresolved questions

Accepted on 2026-12-25 with the recommendation of each question below.

1. **May the report be read without a new step-up?** Recommended: yes. A step-up of five minutes can
   end before the work does, and the report has no value of an entry.
2. **Is one verification for each person enough?** Recommended: yes, until somebody needs more. A
   higher number needs no change of the routes.
3. **Should it take the `database` parameter for legacy chains?** Recommended: not now, and answer
   400. It needs one more permission and column, and the synchronous route has it.

## Future possibilities

A general mechanism for long operations, if a second one needs it.

## Implementation notes

Where the code differs from the text above or goes beyond it:

- **The 429 names the whole address.** `value` has the `id`, the `stream` and the `partition` of the
  active verification. The id alone does not reach a row of another chain.
- **A dead node.** Its row is taken again when its lease ends, after at most 2 minutes. The wait of
  one minute is for an attempt that throws.
- **A retirement during the walk** uses one of the 3 attempts, so it cannot repeat without end. The
  next attempt starts at once.
- **`Retention` counts again at each renewal of the lease**, so a row does not expire while its
  attempt runs.
- **The options of the worker** are `AuditVerificationWorkerOptions`. The verifier already has an
  `AuditVerificationOptions`, which gains `MaximumIssues`.
- **The start check** looks at the model of the context, not at the database or its grants. The guide
  has the grant for separate logins.
- **`issueCounts`** has the names of the kinds as keys, while `issues[].kind` is a number with the
  default JSON options, as on the synchronous route.
- **A range that ends before its start** is not refused, because the synchronous route does not refuse
  it either.
