# RFC 0026: Audit status, webhook groups and queued traces

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-25
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/56
- Tracking issue: [#61](https://github.com/fabricatorsltd/tasselli-dotnet/issues/61)
- Supersedes: None
- Superseded by: None

## Summary

Six small additions that adopters asked for, in one text because each is too
small for its own: a list of the audit chains with their state, an audit filter
by the code of an act, a guarded HTTP client without trace headers, a cap for
the webhook deliveries of a group of scopes, the trace id of the request on
queued work, and webhook registration in a process without DNS.

Each one is opt-in, for the database model too: a host that changes no code gets
no new column, table or index and needs no migration. If accepted, the code
comes after 0.40.0.

| # | Request | Schema change | Default |
| --- | --- | --- | --- |
| 1 | List of audit chains | None | Not registered |
| 2 | Audit filter by code | An index on `audit_entries`, only with the model call | No filter, no index |
| 3 | No trace headers | None | `false` |
| 4 | Cap for a group of scopes | The table `webhook_scope_groups`, only with the model call | `null`, no cap |
| 5 | Trace id of queued work | A nullable column and its index on `mail_outbox`, `notifications` and `webhook_messages`, each only with its model call | Nothing stored |
| 6 | No DNS at registration | None | `true`, as today |

## Motivation

1. No reader says how far each audit chain is sealed or covered. An adopter
   queries the audit tables itself, so a change of them would break its page.
2. `AuditEntryQuery` filters by entity, action and period. "Every refund" is a
   question about the reason code, and nothing filters by it.
3. `SuppressActivityHeaders` is internal, and only the webhook sender sets it. A
   host that probes a third party with the guarded client sends its
   `traceparent` and baggage there.
4. An adopter has one scope for each client and many clients for each account.
   `PerScopeInFlight` limits one scope. With the defaults and one node, four
   slow clients of an account, each with one endpoint, hold all 8 places.
5. Workers send mail, notifications and webhooks later, outside the trace of the
   request. Its trace id leads to none of them.
6. The URL check resolves the name, so the process that creates subscriptions
   needs DNS. An adopter runs that process without DNS by design.

## Guide-level explanation

Take only the lines you need. A model call comes after the call that maps the
table, and you generate the migration as always:

```csharp
modelBuilder.ApplyTasselliAuditTables("audit");
modelBuilder.ApplyTasselliAuditReasonCodeIndex();     // 2: an index
modelBuilder.ApplyTasselliWebhooks("webhooks");
modelBuilder.ApplyTasselliWebhookGroups("webhooks");  // 4: a table
modelBuilder.ApplyTasselliWebhookTraceId();           // 5: a column, an index

builder.Services.AddTasselliAuditChainReader<AppDbContext>();   // 1
builder.Services.AddTasselliWebhooks(DeclareTypes, options =>
{
    options.PerGroupInFlight = 5;                               // 4
    options.ResolveNamesAtUrlCheck = false;                     // 6
});
using HttpClient probe = GuardedHttpClientFactory.Create(
    new GuardedHttpOptions { SuppressActivityHeaders = true }); // 3
```

The product puts each client in the group of its account, and an operator's page
asks for the chains:

```csharp
await groups.SetAsync(client.Scope, client.AccountId, ct);
AuditChainPage? page = await chains.ListAsync(new AuditChainQuery(AuditStream.Records), ct);
```

When `Waiting` is 0 and `UncoveredSince` is null, nothing waits in the queue of
the chain and a checkpoint covers all that is sealed. A checkpoint comes after
an hour or 10,000 entries by default, so an `UncoveredSince` of up to about an
hour is normal. With the trace id of a request, support finds its mail through
`MailOutboxFilter.TraceId`.

## Reference-level explanation

### Rules for all six

- **The model call is the switch.** Each schema addition has a call of its own,
  as `ApplyTasselliAuditRetirements` has today
  (`src/Tasselli.Auditing.EntityFrameworkCore/AuditRecords.cs`). A call that
  adds to a table throws when it comes before the call that maps the table, or
  when the name is taken. The stores look for what the call added and not for a
  column of that name, so a `TraceId` column that a host added stays its own.
- **Used but not mapped fails and names the missing call**, except the index of
  request 2, which only makes its filter fast. Mapped but not used changes
  nothing.
- No handwritten SQL, no filtered index and no new dependency. Every query runs
  on PostgreSQL and on SQL Server. No new member on an interface that a host may
  implement, as [RFC 0015](0015-webhook-delivery-control.md) decided.

### 1. List of audit chains

```csharp
public interface IAuditChainReader
{
    Task<AuditChainPage?> ListAsync(AuditChainQuery query, CancellationToken cancellationToken);
}

public sealed record AuditChainQuery(AuditStream Stream)
{
    public short DatabaseIndex { get; init; }  // 0 with one database
    public int Limit { get; init; } = 50;      // 1 to 100
    public string? Cursor { get; init; }       // NextCursor of the page before
}

public sealed record AuditChainPage(ImmutableArray<AuditChainView> Items, string? NextCursor);
public sealed record AuditChainView(
    string ChainId,
    long? SealedSequence,             // null without a head, 0 before the first seal
    long Waiting,                     // entries that wait for their seal
    long? CheckpointSequence,
    DateTimeOffset? CheckpointAt,
    DateTimeOffset? UncoveredSince);  // when the next entry was sealed
```

- **Which chains.** Every chain with a head or a waiting entry, in the order of
  its id. A chain that the sealer has not taken yet has no head.
- **What waits.** `Waiting` counts the rows of the queue (`audit_pending` or
  `access_pending`) that have an entry of the same chain and no seal. The sealer
  takes the same rows (`ListPendingAsync` in
  `src/Tasselli.Auditing.EntityFrameworkCore/EfRecordsChainSource.cs`). It seals
  nothing in a closed chain, so there the number never goes down.
- **Which stream.** One for each call: `Records` from the database with this
  index, `Access` from the identity database, where any index but 0 is refused.
  An invalid query is `Audit.InvalidValue`. An unknown database, or a stream
  that the host does not have, answers null.
- **Cost.** A page reads the whole queue once, with the entry and the seal of
  each row, like each pass of the sealer. The checkpoint and the next seal are
  point reads in an index. Ask once a minute.
- **Login.** `AddTasselliAuditChainReader<TContext>(contextFactory: null)` reads
  as the application, like `IAuditEntryReader`. The factory serves `Records`,
  for a host whose application login sees one tenant only; `Access` comes
  through its registered source. The login of the factory needs `SELECT` on
  `audit_entries`, `audit_pending`, `audit_seals`, `audit_chain_heads` and
  `audit_checkpoints`, and a policy that shows every chain. No role of the guide
  has just these, so we add one to its scripts. With a database for each tenant
  the router opens it, and start refuses a factory.
- **No HTTP route.** The ids name the partitions of every tenant, while
  `IAuditReadAccess` decides for one. The host shows the list behind its own
  permission.

**Failure cases.** With a row-level policy for one tenant and no factory, the
list is short or empty and no error says so; the guide will say it. An entry
with neither a seal nor a row in the queue is not in the list: the daily
maintenance of the sealer counts these, 7 days back by default, in
`tasselli.audit.orphan_entries`. The list checks no hash and no signature:
`AuditChainVerifier` stays the check.

**Tests.** Both streams; a chain with waiting entries only; a closed chain with
waiting entries; a queue row without its entry and one already sealed, which do
not count; a page break; a chain after a retirement; an unknown index; a policy
for one tenant, with and without the factory.

### 2. Audit filter by code

```csharp
// AuditEntryQuery
/// <summary>The whole AuditReason.Code, 1 to 100 characters, as the database
/// compares it. Map ApplyTasselliAuditReasonCodeIndex first.</summary>
public string? ReasonCode { get; init; }
```

The code is the one the act gave, such as `order.refunded`, stored in
`audit_entries.ReasonCode`. The filter takes the whole code, stays inside one
partition and combines with the others. The database compares it, so a
case-insensitive collation, the default of SQL Server, also finds
`Order.Refunded`. The list route and the reveal of a list take it as
`reasonCode` (`src/Tasselli.Auditing.AspNetCore/AuditEntryEndpoints.cs`).

- **Hash and cursor.** A recorded view or reveal stores
  `AuditEntryQuery.Hash()`, and a cursor is bound to its filters. The code
  enters both only when it is set, so a query without it keeps both.
- **The index** is `(ChainId, ReasonCode, RecordedUtcTicks, Id)`. A host asks
  for it, because `audit_entries` is the largest table, each index costs a write
  for every audited row, and most hosts never filter by code. It gives the
  default order, `Recorded`. In `Sequence` order the database can still walk the
  whole chain for a rare code, so use `Recorded` with this filter.
- **Without the index** the answer is right, but the database walks the chain
  from the newest entry until the page is full. A rare code reads the whole
  chain, which can take longer than the login allows.

**Failure case.** A node of an older version ignores `reasonCode` and answers,
or reveals, the unfiltered page. Update every node before a client sends it.

**Tests.** Hash and cursor without a code equal values stored before the change;
a cursor of one code is refused with another; both orders; both databases use
the index for `Recorded`; the model does not change without the call.

### 3. Guarded HTTP without trace headers

`GuardedHttpOptions.SuppressActivityHeaders`
(`src/Tasselli.Kernel/Net/GuardedHttpOptions.cs`) becomes public. The default
stays `false`, and the webhook sender goes on setting it.

- With `true` the client adds no trace context and no baggage header. A header
  that the code puts on the request itself is still sent.
- It records no client span either: .NET makes the span in the handler that
  writes the headers and [leaves out
  both](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Net.Http/src/System/Net/Http/SocketsHttpHandler/SocketsHttpHandler.cs#L535-L539).
  The HTTP metrics stay. A host that wants a span starts an activity around the
  call. The XML documentation will say this.

**Tests.** With an activity and baggage active, a server sees the headers by
default and none with the option; no client span, but the metric.

### 4. Cap for a group of scopes

```csharp
// WebhookOptions
/// <summary>Deliveries of one group of scopes in flight; PerScopeInFlight to
/// Parallelism - 1; null, the default, sets no cap.</summary>
public int? PerGroupInFlight { get; set; }

// Tasselli.Webhooks; AddTasselliWebhookStore registers it
public interface IWebhookScopeGroups
{
    /// <summary>Puts the scope in a group; null takes it out.</summary>
    Task SetAsync(string scope, string? group, CancellationToken cancellationToken);
}
```

`ApplyTasselliWebhookGroups(schema)` maps the table `webhook_scope_groups`: the
scope as key, and the group with an index. A group is an opaque text of 1 to 200
characters, such as an account id. Use one that names no person: the erasure
does not read this table. The group belongs to the scope, not to each
subscription:

- **At create** the product calls `SetAsync` for the scope, before a tenant adds
  a subscription. Tenants write that request, so it does not carry the group.
- **A move** is the same call and changes one row. What is in flight counts for
  the new group from the next claim.
- **At the upgrade** a scope without a row has no group and keeps today's caps.
  The product calls `SetAsync` once for each scope to group.
- **`PurgeScopeAsync`** deletes the row too. Each change writes the audit entry
  `webhooks.scope-group-changed` in its transaction. No member reads the group
  back: the product owns that mapping.

**Counting** follows the scope cap
(`src/Tasselli.Webhooks.EntityFrameworkCore/WebhookWorker.cs`): the leased rows
of all nodes, joined with the group of their scope. Test messages, challenges
and deliveries whose gate check failed count, as today. Nodes that claim at the
same moment can pass this cap for a short while, like the others. The cap counts
inside one database: a group with scopes in several databases has it in each.
The process that dispatches reads the option.

**Turns.** Today a claim goes round the scopes by name, serves those with the
fewest deliveries in flight first and keeps its position in memory. With the cap
on it goes round the groups in the same way, where a scope without a group is a
group of its own, and inside a group round its scopes. The position inside a
group is in memory too, and dropped when nothing of the group is due. A group
and an ungrouped scope with the same text stay apart. So a group with thirty
waiting scopes and room for one delivery serves each of them in turn, and takes
one turn among the others, not thirty.

**Failure cases.**

- Start refuses a value outside the limits, which are 4 to 7 with the defaults.
- Two slow groups with a cap of 4 still fill 8 places. Keep `Parallelism` above
  the cap times the number of slow groups to withstand.
- A delivery whose gate check failed keeps its place, up to 10 minutes each
  time, and now counts for the whole group. With a cap of 4, one client with two
  endpoints is then enough to stop its account. Set the cap above
  `PerScopeInFlight`; a few such clients can still do it together.
- With the cap set and the table not mapped, the pass of the database fails:
  nothing is sent, disabled or purged there until the call is added.
- The table needs the grants and the row-level policies of the other webhook
  tables; we add them to the scripts in the guide. If the dispatcher cannot see
  its rows, the cap is off and no error says so.

**Tests.** The cap over several scopes and two nodes, with test messages,
challenges and a failing gate; the thirty scopes above, with others after them;
a move; the cap without the table; a purge; today's queries without a cap.

### 5. Trace id of queued work

Each model call adds a nullable column `TraceId` of 32 characters and an index:

| Call | Table | Written by |
| --- | --- | --- |
| `ApplyTasselliMailTraceId()` | `mail_outbox` | Every enqueue |
| `ApplyTasselliNotificationTraceId()` | `notifications` | The publication |
| `ApplyTasselliWebhookTraceId()` | `webhook_messages` | The publication, a test message, a challenge |

The value is the W3C trace id of the current activity, as in
`X-Tasselli-TraceId`, the logs and, by default, the audit entries.

- **A mail made from a notification** takes the id of the notification, or none
  when that column is not mapped, and never the id of the worker.
- **A digest** has many origins, so its mail keeps none. Each notification in it
  keeps its own id and leads to the digest.
- **A webhook delivery** has the id through its message. Retries and
  redeliveries keep the id of the publication.
- **A batch** gives each of its mails the same id. A duplicate leaves the first
  row as it is, so a repeated request finds nothing under its own id.
- **A background job** gives its own id. Without a W3C activity there is none.
- **A request that was not sampled** gives its id too, since its answer and the
  logs carry it. Only the trace backend has nothing for it.

**Search.** `MailOutboxFilter.TraceId` finds the mails.
`MailOutboxEntry.TraceId` shows the id, so a page of the outbox also leads from
a mail to its request. The host reads notifications in its own context, with
`EF.Property<string?>(row, "TraceId")`. `AddTasselliWebhookStore` registers a
small reader for webhooks:

```csharp
public interface IWebhookTraceReader
{
    Task<IReadOnlyList<WebhookTraceMatch>> FindAsync(string scope, string traceId, CancellationToken cancellationToken);
}

public sealed record WebhookTraceMatch(
    string MessageId, string Type, DateTimeOffset PublishedAt,
    Guid? SubscriptionId, Guid? DeliveryId);
```

It answers one item for each delivery, newest first, at most 100. A message
without a delivery gives one item with null ids: it is not fanned out yet, or no
subscription wants it. An id lives as long as its row: by default 30 days for a
finished mail, 90 for a notification and 14 for a webhook message.

**No span and no link.** The mail and webhook workers record no span of their
own, so there is nothing to link; the notification dispatcher does (question 3).
A child of the request's span would be wrong, since a delivery can run hours
later. The id stays inside the host: no mail header, webhook header, payload or
tenant route carries it.

**Failure case.** A search without the column throws and names the missing call.

**Erasure.** The id leads to the logs of the request. So a mail that an erasure
redacts loses it with the other keys of the row (`ClearKeys` in
`src/Tasselli.Infrastructure/Mailing/MailErasure.cs`). A notification that the
erasure keeps for its other readers loses it too, whether the person wrote it,
is mentioned in it or is the staff member behind it. A copy on a mail to
somebody else, and a webhook message that does not name the person, keep the id
until their retention ends.

**Tests.** Each origin above; a host's own `TraceId` column; a worker with an
activity of its own; the search in both databases; an erasure, with a mail and
with the three kinds of notification that stay; no trace header on a mail or a
delivery; the model does not change without the calls.

### 6. Webhooks without DNS at registration

```csharp
// WebhookOptions
/// <summary>Resolves the host name of a new or changed URL and checks its
/// addresses; default true. False leaves that to every connect.</summary>
public bool ResolveNamesAtUrlCheck { get; set; } = true;
```

With `false`, `src/Tasselli.Webhooks/WebhookUrlChecker.cs` skips the resolution
and nothing else. The form, the port, the refused names such as `.internal` and
the `AllowedDestinations` callback are checked as today. An IP address in the
URL still has to pass the address rule, `DeniedNetworks` and `DenyAddress`. For
a name these then apply only at every connect of the delivering process, which
checks them today too and ignores the option.

**Failure cases.**

- **A wrong name is accepted.** The person sees it later: each attempt in the
  delivery log is `Unreachable`, as for a server that is down. After
  `DisableAfter`, 5 days by default, the subscription is disabled.
- **With `VerifyEndpoints` on**, the subscription stays `Unverified` and its
  challenge ends `Attempted`, so a wrong name never gets an event. The guide
  will recommend the two together.
- **The signal `tasselli.webhook.address-refused`** then also comes for a name
  that always pointed to a private address. Today it fails the check at create.

**Tests.** A resolver that throws when it is called; an address, a port, a name
and a callback that are refused; a name with a private address, accepted at
create and refused at the delivery; the challenge of a wrong name.

### Compatibility and upgrade

Apply a migration before the code with the model call. New columns are nullable:
older nodes go on writing, and a rollback needs no schema change.

| # | What the host does | While two versions run |
| --- | --- | --- |
| 1, 3, 6 | Registers the reader or sets the option | Nothing to note |
| 2 | Adds the model call, builds the index online on a large table, updates every node, then lets clients filter | An older node ignores the filter |
| 4 | Adds the model call and the migration, deploys, calls `SetAsync` for its scopes, then sets the cap | An older dispatcher counts no group, so the cap holds once all are updated |
| 5 | Adds the model calls and the migration, builds the indexes online on large tables, then deploys | Rows of older nodes have no id, and nothing is filled in later |

A host's own `IMailOutbox` or `IAuditEntryReader` must apply the new filter, and
its own `IMailOutboxWriter` must store the id. No error says that one does not.

### Delivery plan

Each part ships alone, with its tests, guide text and changelog entry: requests
3 and 6, which are options only; request 1; request 2 with its index; request 4;
request 5, first mail, then notifications, then webhooks.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Names of all tenants | A tenant's auditor sees the chain list | No route; the host's code decides who sees it |
| A filter widens a read | A client sends the code of another tenant's act | The filter works inside the partition, after `IAuditReadAccess`; the recorded hash covers it |
| A tenant leaves its group | It wants to escape the cap | No route and no request field carries the group; each change is audited |
| The trace id gets out | A receiver links the requests of the host | Nothing that is sent carries it |
| A chosen trace id | A caller hides among other requests | With Tasselli's request correlation only a caller that `IncomingTraceContext` trusts can choose it; without it, every caller can. The id is a search key, never a permission |
| A private address behind a name | It is registered while the resolution is off | The delivering process refuses it at every connect and raises the signal |

An unauthenticated caller learns nothing new: the one new route parameter is
behind the access check of its route. The chain list shows no content of an
entry, so reading it is not recorded.

## Drawbacks

- A host can forget one of five model calls. Most then end in an error at the
  first use. Without the column on `notifications` there is none: the mails made
  from them just have no id.
- The claim of the webhook worker takes turns on two levels.

## Rationale and alternatives

RFC 0015 gave one nullable column to every host that maps the webhook tables.
This text does not repeat that: [EF Core refuses
`Migrate()`](https://learn.microsoft.com/en-us/ef/core/what-is-new/ef-core-9.0/breaking-changes#pending-model-changes)
while the model has changes without a migration, so a column for everybody is
work for everybody.

| # | Alternative | Why not |
| --- | --- | --- |
| 2 | Only a note on an index of the host's own | The right shape follows from Tasselli's query, so Tasselli should own it |
| 4 | A column on `webhook_subscriptions` | A move changes a row for each subscription, and a scope without one has no row to hold its group |
| 4 | A callback that names the group | The claim leaves out full groups inside its query, so the database has to know them |
| 5 | A table beside for the ids | A second insert for each queued row and a retention of its own |
| 6 | A public name resolver | More surface to keep stable, when the need is only to skip a step |

Without this change adopters go on reading the audit tables directly.

## Prior art

- Between the sender of a message and its consumer,
  [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/messaging/messaging-spans/)
  uses links by default, not a parent. A link needs a span on both sides.
- .NET turns propagation off when
  [`ActivityHeadersPropagator`](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.socketshttphandler.activityheaderspropagator)
  is null, which is what request 3 opens.

## Unresolved questions

Accepted on 2026-12-25 with the recommendation of each question below.

1. **Request 2: an index on request, or for every host?** Recommendation: on
   request. A host that forgets the call gets a slow filter. For everybody, each
   audited row costs one more write and every host has a migration.
2. **Request 4: turns by group, or by scope as today?** Recommendation: by
   group. An account with a hundred clients then waits like an account with one.
   The price: each of these clients waits for the turns of all the others. By
   scope, the account gets a hundred turns, up to its cap.
3. **Request 5: does a queued row keep the trace id, or the whole
   `traceparent`?** Recommendation: the id. The whole value allows a link, for
   the notification dispatcher now and for the other workers once they have
   spans. But the search needs the id in a column anyway, so the whole value is
   a second column, now or later.
4. **Request 5: is the webhook search in one scope, or in the whole database?**
   Recommendation: in one scope, like all the webhook management. The price: the
   caller has to know the tenant already. A search over the database starts from
   the id alone but reads across tenants, so it needs a permission for operators
   and, under row-level security, a login that sees every scope.

## Future possibilities

A route for the chain list, once a permission for operators exists, and spans
for mail and webhook deliveries with a link to the request.
