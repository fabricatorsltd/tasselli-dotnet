# Changelog

## 0.41.0 (2027-01-02)

- Add the package `Tasselli.Push`: `AddTasselliPush` and `IPushSender` send a push to one
  phone through Apple (APNs) or Google (FCM HTTP v1), with the keys of the host, a time
  budget and explicit outcomes. It stores nothing and adds no route. The guide is
  `sending-push`. It is not `AddTasselliApprovalPush`, which asks a waker or a relay.
  It also pushes to a browser (Web Push): a `Web` part of the app with a VAPID key
  (`VapidKeys`), `PushTarget.ForWeb` and `PushPlatform.Web`. The payload is encrypted for
  the browser, and only public addresses are called, or the `AllowedHosts` you list.
  The package `Tasselli.Push.AspNetCore` has `MapTasselliPushTestPage`, a page to try a
  push by hand, in the development environment only.
  The package `Tasselli.Push.EntityFrameworkCore` is opt-in on top of it:
  `AddTasselliPushPhones<TContext>` keeps phones behind opaque handles on the context of
  the host, with targets sealed by `IBinarySecretProtector` (`IPushPhones`,
  `IPushHandleSender`), sending limits in memory or an `IPushLimiter` of the host, and
  `AddTasselliPushPhoneSweep<TContext>` for silent and dead phones. A host that uses it
  calls `ApplyTasselliPushPhones` and generates a migration.
- `AddTasselliCommittedActionLimiter<TContext>` registers `ICommittedActionLimiter`, the
  limits of `IActionLimiter` committed in a transaction of their own, for attempts that
  count even when the action fails.
- A notification type can allow push (`InboxChannel.Push`): the dispatcher sends title,
  text, link and id to each device of a person, in their language, with retries for each
  device, and the person can turn it off. The host gives `IInboxPushDevices` and
  `IInboxPushSender`, calls `ApplyTasselliNotificationPush` and generates a migration;
  `AddTasselliPushNotifications` is the sender for phones and browsers behind handles.
  `PushTitleOnly` and `PushText` keep private text off a locked screen. Nothing changes
  for a host where no type allows push.
- A host can withdraw every notification it published about one thing, such as a cancelled
  order: `InboxPublication.WithdrawalKey` names it, and `INotificationWriter.WithdrawAsync`
  withdraws them in the transaction of the host. They leave every inbox, and what was not
  sent yet is not sent. A host that uses it calls `ApplyTasselliNotificationWithdrawal` and
  generates a migration, which adds one nullable column with an index.
- `PushUrgent` marks a notification type whose push waits for the person now, such as a
  request to approve a sign-in: it asks to pass a Focus (`time-sensitive` on Apple, the key
  `urgent` in the data elsewhere) and waits behind no ordinary push. `InboxPush.Urgent`
  tells your own sender. Nothing changes without it.
- A push that was sent is taken off the phone when its notification is withdrawn or its
  person removes it, as far as the phone lets it. The app has to handle the key `remove` of
  a silent push. A sender of your own adds `IInboxPushSender.RemoveAsync`; without it the
  push stays. For this a sent push keeps its person for `PushRemovalWindow`, 7 days; zero
  turns it off. `PushKind.Background` sends any push that shows nothing.
- A person can remove a notification from their own inbox: `INotificationInbox.RemoveAsync`
  and `POST /notifications/{id}/remove`. A mandatory one has to be read first. Every host
  with `MapTasselliNotifications` has the route. It needs no migration.
- `AddTasselliCache` takes a rule on the key and the type of a value: only what the rule
  names goes to the distributed cache, the rest stays in the memory of the instance, and a
  change still tells the others. A set of such a value also deletes what the distributed
  cache had under its key. Nothing changes without a rule.
- `RemoveAsync` of `FusionCacheService` waits for the distributed delete also when the host
  lets those operations run in the background: the next read could take the old value back.
- A signed-in person can connect their Google or Microsoft 365 calendars by consent.
  The application reads them, publishes events into a calendar that Tasselli creates
  for the connection, or both: `AddTasselliCalendarProviders`,
  `AddTasselliCalendarConsent<TCompletion>`, `ICalendarReader`,
  `AddTasselliCalendarPublishing` with `ICalendarPublisher`, and an
  `ICalendarConnectionAuthority` of the host, which also limits the calendars that may
  be read. Publishing touches no other calendar. The guide is `connecting-calendars`.
- Add the packages `Tasselli.Calendars`, `Tasselli.Calendars.Google` and
  `Tasselli.Calendars.MicrosoftGraph`.
- `AddTasselliCalendarGrants<TContext>` with `ApplyTasselliCalendarGrants` adds the
  tables `calendar_grants`, `calendar_revocations` and `calendar_publications`, with
  erasure and recovery after a restore (`CalendarDisconnected`). Only a host that uses
  them needs a migration.
- Start refuses a calendar provider with the client id of a mailbox provider, or of the
  same Google Cloud project as one, in the same process.
- `AddTasselliSingleTenantDatabase` has an overload with the index of the database,
  for a process that opens one database out of several. The audit trail then accepts
  the company partitions of that index only. It throws when a router is already
  registered. Do not use it to move a database that already works with index 0:
  stored data carries the index.
- `AuditChainView` has `CheckpointKeyId`, the id of the key that signed the last
  checkpoint, and `IAuditChainReader.TotalAsync` answers the entries that wait, the
  oldest of them and the oldest seal without a checkpoint in one database.
- Signed calls carry commands: POST, PUT, PATCH and
  DELETE, without a body or with JSON of 64 KiB at most, whose signed digest the
  receiver checks before routing. A receiver accepts them only after it sets
  `MaximumCommandBytes`. Update the receivers before a caller sends the first one.
- `RefuseRepeatedSignedCall` on an endpoint refuses the second copy of a signed request
  with a 409 `SignedCalls.Repeated`. It uses the table of
  `AddTasselliIdempotencyStore`, or an `ISignedCallRecorder` of the application.
- The app that approves a browser request with its device key can show where the browser
  seems to be: register an `IApproximateLocationResolver` over a geolocation source of
  yours. `location` in the answer of `/device-key-approvals/open` is then `{country,
  region, city, radiusKilometers, latitude, longitude}`, approximate and coarsened, and
  stays null without one. `DeviceKeyApprovalOptions.LocationTimeout` limits the wait.
- `POST /device-key-approvals/pending` lists the requests that wait for the person, so the
  app needs no QR code. Every host with `AddTasselliDeviceKeyApprovals` has the route,
  and each begin of an approval writes one more row to `authentication_challenges`.
- `AddTasselliApprovalPush` wakes the phone when a browser begins a device key approval,
  through an `IApprovalWaker` of yours or a relay at `ApprovalPushOptions.Relay`. No
  official relay runs yet, so there is no default address and start fails without one of
  the two. The app stores its handle with `POST /device-key-approvals/push`, the begin
  answers gain `notified`, and "This wasn't me" stops the wake-ups for an hour. A phone
  is woken only while the session that stored its handle is live, which a host with its
  own `IInteractiveSessionStore` answers in `FindLiveSessionsAsync`. Without
  the call nothing of this is there, except that a begin accepts `push: false`.
- `GET /state` has `mfa.recoveryReplacement: true` in a recovery session that may replace a
  lost factor (`AllowRecoveryFactorReplacement`), so a client can offer it. It is left out
  in every other session.
- A mail queued before a host registers `AddTasselliSingleTenantDatabase`, which
  `AddTasselliIdempotencyStore` and other stores do for it, is still sent: the outbox takes
  a payload without a database index and one with index 0 for the same database. Before,
  the item ended `Failed` with `PayloadUnreadable`. Hosts that share one outbox need this
  version on each of them before one registers such a store. A router over several
  databases, or another index, still refuses the item, so drain the outbox before you
  add one.
- `IIdempotencyFeature.Forget` frees the `Idempotency-Key` of a request that succeeds, such
  as a 202 for work that waits on something else: a repeat runs the operation again.
- Each refusal of the `Idempotency-Key` header writes an Information line with its code in
  the category `Tasselli.Idempotency`.
- `GET /state` has `features.idempotencyKey: true` on a host with `AddTasselliIdempotency`
  and a store. `features` then appears also without the action confirmation, with
  `actionConfirmation: false`: a client reads that member, not the presence of `features`.
- The erasure of a subject also deletes the attempt limits of its device key enrollments,
  approvals and wake-ups.
- Breaking: a host that implements `IAuditChainReader`, such as in its tests, must add
  `TotalAsync`.
- `NotificationTypeBuilder.Defaults` has a new optional parameter: recompile the code that
  calls it.

A host that uses none of this sees no change, except for the route
`/device-key-approvals/pending` and its row on a host with device key approvals, and the
route `/{id}/remove` beside the other inbox routes.

## 0.40.0 (2026-12-29)

- With `AddTasselliTenantDatabases`, `AddTasselliDatabases` takes the list of
  tenants from the last read of the catalog, is Degraded while the catalog cannot
  be read and Unhealthy once the list is older than `MaximumStaleness`, also with
  `accountOnly`, and names each database with unreachable, timeout, identity,
  schema or credential. For every host, a database the run has no time for counts
  as not checked instead of unreachable, the next run begins with it, and the
  limit of a run follows the registered `TimeProvider`.
- The pass of `AuditRetentionService` goes on with the next database when the
  retention of one fails. It logs the index and the error type of a tenant, and
  the error of the account database at the end. `RetireAsync` still stops at the
  first database that fails.
- A read of the packaged notification texts, which several publications share,
  no longer runs in the tenant of the first one.
- The packages carry their XML documentation, so an editor or a coding assistant
  shows the summaries of the types and members that have one. The API reference
  gains the summaries of constructors, fields and parameters that it left out.
  This change does not touch the public API.
- The analyzer in `Tasselli.Authoring` carries its debug symbols. The symbols of
  the other packages were already on the nuget.org symbol server.
- Add `IRequestRefusalObserver`, which tells a host about the requests of a valid
  session that `EvaluateEveryRequest` refuses: the subject, the session, the
  endpoint, the decision and whether the answer is 403 or 503. It is called at most
  once per session, endpoint, code and reason in an hour on each node, with a count,
  and never changes the answer. A host that does not register one sees no change.
- Add `MailOutboxRejectedException`, which a custom `IMailOutboxRenderer` throws to
  refuse an outbox item for good, such as a limit per recipient or a blocked
  address. The item ends `Failed` without a retry and without asking the failure
  classifier, and the row, the delivery log and the observer carry its short code.
  An item that may already have been delivered still ends `UnknownOutcome`. A
  renderer that does not throw it sees no change.
- Add `AddTasselliMailOutboxProtector`, which gives the mail outbox its own
  `IBinarySecretProtector`, for example over a separate key ring. The writer, the
  dispatchers, the previews and the mail erasure use it, and the other modules keep
  the registered one. Drain the outbox before you switch: an item that another
  protector wrote ends `Failed` and the mail is lost. A host that does not call it
  behaves as before. `EfMailOutbox`, `EfMailPreviewStore` and `MailOutboxDispatcher`
  take a new optional constructor parameter, which breaks binary compatibility:
  recompile code that constructs them.
- Add `MailOutboxOptions.Lanes`, opt-in, so that a large backlog no longer delays
  urgent mail. A `MailOutboxLane` keeps `Reserved` places of every batch for the items
  of the app ids or template keys it names; the places it does not need go to the
  other mail, which always keeps some of its own. It works for the single and the
  tenant dispatcher, needs no migration and applies to mail already queued. A host
  that sets no lane sends the same queries as before.
- Add `AddTasselliTenantConnectionLimitCheck`, which adds every database of the
  `ITenantDatabaseRouter` to the opt-in connection limit check, each compared
  with the limit of its own server. `ConnectionLimitOptions.Interval` repeats the
  check for tenants added while the host runs, and a repeated check logs only what
  changed. Without the call and without `Interval` the check works as before, apart
  from the next fix.
- Breaking: a host can no longer implement `ITenantDatabaseRouter`, also in its
  tests. It has internal members, so that background work, erasure, sealing and
  retention can run inside the tenant of their database. A host with one database
  registers `AddTasselliSingleTenantDatabase` and sees no change. The router for a
  database per tenant comes with tenant isolation (RFC 0017).
- Fix the server names of the connection limit check. Two host lists written with
  an alias of `Host`, such as `Server=a,b`, counted as one server and could give a
  false warning, and one server written in two letter cases counted as two.
- Add the tenant scope of RFC 0017, opt-in. `AddTasselliTenantScope` registers
  `ITenantScope`, the tenant of the running operation, and `UseTasselliTenant` runs
  each endpoint marked with `RequireTasselliTenant` inside the tenant selected on the
  session. Every request asks `ISessionClaimsSource` again and applies the tenant's
  MFA and access rules, and a step-up proof is still redeemed once.
  `HttpContext.RunInTasselliTenantAsync` does the same for a tenant the handler
  names. Work that outlives its tenant has none. A host that does not call these
  methods sees no change.
- Add the package `Tasselli.Tenancy.Rows.EntityFrameworkCore`, opt-in, for a host
  whose tables hold the rows of many tenants (RFC 0017). `IsTenantOwned` and
  `IsSharedByTenants` declare each entity and `AddTasselliTenantRows` protects them: a
  query returns the rows of the current tenant, a save writes no row of another one,
  and the host does not start while an entity is undeclared or a mapping would leave
  rows unprotected. Without `AddTasselliTenantRows` the first query throws; a context
  that only reads can call `UseTasselliReadOnlyTenantRows`.
  `ITenantRows.RunAcrossTenantsAsync` runs the work that is meant for every tenant. A
  table that already has its tenant column needs no migration. An audited entity of a
  tenant still needs a concurrency token of its own for `DisconnectedUpdates.Reload`.
  A host that does not use the package sees no change.
- Add the package `Tasselli.Tenancy.Catalog.EntityFrameworkCore`, opt-in, for a host
  with a database for each tenant (RFC 0017). `AddTasselliTenantDatabases` registers
  the router over a catalog in the account database and the `IDbContextFactory` of
  the tenant context, which opens the database of the running tenant and throws
  outside one. Before the work of a tenant starts, Tasselli checks that the tenant is
  active and that its database holds the identity the catalog names. Known tenants
  keep working for `MaximumStaleness` while the catalog cannot be read. The host maps
  the catalog with `ApplyTasselliTenantCatalog` and the identity row with
  `ApplyTasselliTenantIdentity`, and generates both migrations. A host that does not
  use the package sees no change.
- Add `AddTasselliTenantProvisioning`, opt-in, to
  `Tasselli.Tenancy.Catalog.EntityFrameworkCore`: `ITenantProvisioning` creates,
  adopts, migrates, suspends and retires the tenant databases, replaces and reseals
  their connections and runs work such as an import in a suspended tenant (RFC 0017).
  The host writes the code that needs an administrator in `ITenantDatabaseHost`.
  Tasselli records each step, so a creation goes on after a process that died, and
  checks that a database belongs to the tenant before it is migrated. Use it only in a
  separate process with a login that writes the catalog. An operation that is refused
  says why: `ErrorType` of its result, or `Reason` of `TenantProvisioningException`. A
  new id that differs from a known one only in letter case or in spaces at the end is
  refused with `IdInUse`. With the audit trail registered, each change of a tenant
  adds an entry in the same transaction. A host that does not call it sees no change.
- Add a connection test for the sign-in providers of `AddTasselliExternalProviders`. An
  administrator makes a real sign-in at the provider, also while it is disabled, and
  sees the name, the email and the sign-in methods it sent, or the reason it failed.
  The test opens no session, links no account and keeps no token.
  `ExternalLoginBridge.BeginTestAsync` starts it, and `ReadTest` reads the result in
  the same browser for five minutes. `IExternalProviderSource` has to return disabled
  definitions for it, which sign-in keeps refusing. A host that does not call the two
  methods sees no change (RFC 0024).
- Add `TasselliOidcRegistration.PeekAsync`, which reads the identity behind a
  registration handle and leaves the handle usable. An application can refuse a
  sign-up before the person fills in the form, and redeems at the confirm as before.
  The `OidcRegistrationPreview` it returns opens no session. A look writes nothing and
  refuses what `RedeemAsync` refuses, with the same codes. A custom
  `ILoginContinuationStore` needs no change if its `FindAsync` returns the current
  `Attempts` and `ConsumedAt`. A host that does not call it sees no change (RFC 0027).
- Fix the outcome of a mail when the SMTP server does not answer within
  `SmtpOptions.TimeoutMilliseconds`. Without TLS, or before its handshake, such a
  timeout was not recognized: by default the outbox left the mail `UnknownOutcome`
  after one attempt, a security alert ended `Failed` and a connection check threw a
  bare `TimeoutException`. A timeout before `MAIL FROM` is now `Unavailable`, like a
  refused connection: the outbox tries again, and after `MaxAttempts` the mail is
  `Failed`; an alert is tried again until `MaxDeliveryAge`; the check throws
  `MailConnectionVerificationException`. From `MAIL FROM` on the outcome is unknown:
  the outbox does not send the mail again by default, but the retries of an alert go
  on, so it can arrive many times, as it already could over TLS. The cause is
  `Timeout` over TLS too, where it was `Tls` or `Io`, so three such sends in a row now
  pause the sender. `RequeueUnknownAsync` sends a mail that was left behind while its
  payload is kept, for `UnknownPayloadRetention`; if the server had taken the mail, it
  arrives twice.
- Fix the outcome of a request whose client resets the connection in the middle of the
  body. Behind `UseTasselliExceptionHandler` it could end as an unhandled exception with
  status 500 and an Error in the log, because the server can report the reset an instant
  before it cancels `RequestAborted`. The handler now waits for the abort, for a second
  at most, and the request ends like any other client abort: ASP.NET Core logs it at
  Debug, with status 499 if the response had not started.
- Fix `IBatchUpserter` on stored rows with a column that the entity has no property for.
  Every update set a nullable shadow column, such as a foreign key without a property,
  to null without an error, and a nullable column mapped to a field too. A shadow column
  now keeps its value, and a field takes the incoming one. Values already lost do not
  come back: look for nulls in such columns of the tables that you fill this way. An
  entity with a discriminator, a required shadow column or a column that is read-only
  after the insert, such as the tenant of `IsTenantOwned`, could be inserted but not
  updated. It can now: a read-only column keeps its value, and an incoming row with
  another value there is refused, with nothing written.
- The mail sink of the detection waits longer before each copy of an alert or a digest
  whose outcome is unknown: the wait doubles up to one hour, from one minute for an
  alert and from 5 minutes for a digest. Before, a server that always answered too late
  could get more than a hundred copies of one alert in a day, and a digest every 5
  minutes.
- The callback of a runtime sign-in provider refuses the sign-in when
  `IExternalProviderSource` or another store of the host times out, instead of
  answering 500, and takes a sign-in that began on a node whose clock is up to 30
  seconds ahead. The return path of a sign-in may have characters outside ASCII, such
  as accented letters: they are percent-encoded in the redirect, which Kestrel refused
  at the end of the sign-in.
- The check of an SMTP connection without TLS passes when the server accepted the sign-in
  and then does not answer `QUIT`.
- Fix the factors a sign-in is judged by. The second factor it asks for, and whether
  the new session has to set one up, now follow the factors of the account itself and
  not the summary columns of its row.
- Fix the seal of stored webhook payloads: it covers the scope of the message, as the
  guide says. Messages stored by an earlier version are delivered until their
  `Retention` ends. Upgrade note: stop every old node before you start a new one. An
  older node, also after a rollback, ends a delivery of a message stored by this
  version as `Failed` with `Unreadable`. While the message exists and the subscription
  is enabled, `RedeliverAsync` sends it again; send a test message or a challenge anew
  with `SendTestAsync` or `SendChallengeAsync`.
- Fix an alert whose count reached 2,147,483,647: the count stays there and later
  signals are written.
- Add `ConnectedSmtpOptions.AllowAddress`, opt-in (RFC 0030), with which the host says
  which addresses the server of a connected mailbox may have, for mails and connection
  checks. `AddTasselliConnectedSmtp(configure)` sets it and takes the place of the
  call without arguments. A refused server fails with `InvalidConfiguration` before
  any connection. With the rule nothing is downloaded to check a certificate:
  revocation is not checked, even with `Strict`, and a server that leaves out its
  intermediate certificates is refused, except with `InsecureAcceptAny`: check the
  connections you already have first. `ConnectedSmtpTransport` takes a new optional
  constructor parameter, which breaks binary compatibility: recompile code that
  constructs it. A host that sets no rule sees no change.
- Add `AccountResolution.Address` (RFC 0030), with which an account resolver gives the
  stored address that matched a login. The email login link carries it as
  `EmailLoginLink.Address`. With an invalid address no link goes out and
  `tasselli.email_link.delivery_failures` counts it. `EmailLoginLink.Login` is
  obsolete: a mailer that reads it gets the warning CS0618, an error where warnings
  are errors. Send to `link.Address` or, when it is null, to the address you store for
  `link.Subject`. `var (_, login, _, _) = link` gives no warning: look for it by hand.
- An audit verification reports how many entries of the chain wait for their seal
  (`Waiting`) and since when (`WaitingSince`; RFC 0030), also in the answer of `POST
  {prefix}/{stream}/verify`. While there are any, a verification without `ToSequence`
  answers `Unauthenticated`. Upgrade notes: a job that alerts on `IsValid` sees false
  while entries wait, and always for a closed legacy chain with queued entries. End
  the range at a checkpoint with `ToSequence`, or alert on the other issues,
  `UnsignedTail` and an old `WaitingSince`. Do the same with `toSequence` for the
  `access` stream over the route, where the step-up of the caller is an entry. A
  database login of your own that only verifies needs `SELECT` on `audit_pending` or
  `access_pending`; the documented grants already give it to the application and to
  retention. The span `tasselli.audit.verify` counts this issue too.
- The verification of an audit export counts the decrypted values that the file shows,
  in `RevealedValues` and in `revealedValues` of `tasselli-audit --json` (RFC 0030).
  The answer of the verify route has it too, always 0. The text output of the tool
  changes: it names revealed values only when there is at least one, no longer for
  every export made with `IncludeProtectedValues`.
- Add `GuardedHttpOptions.SuppressActivityHeaders`, opt-in (RFC 0026), with which the
  guarded client sends no trace context and no baggage. .NET records no client span
  for these requests either; the HTTP metrics stay.
- Add `WebhookOptions.ResolveNamesAtUrlCheck`, on by default (RFC 0026). Off, a
  process without DNS can create subscriptions: the host name of a URL is resolved
  and checked only at every delivery, which refuses the same addresses as before. A
  wrong name is then accepted; turn `VerifyEndpoints` on with it.
- Add `WebhookOptions.PerGroupInFlight`, opt-in (RFC 0026), a cap for the webhook
  deliveries in flight of a group of scopes, such as the clients of one account, over
  all nodes. Nodes that claim at the same moment can pass it for a short while, like
  the other caps. A group also takes one turn among the others. `IWebhookScopeGroups`
  puts a scope in its group. A host that uses them calls `ApplyTasselliWebhookGroups`,
  which adds the table `webhook_scope_groups`, applies the migration, sets the groups
  and then the option. With the documented row-level security, give both roles their
  rights on the table; the dispatcher only reads it. A host that makes no call has no
  migration and sends the same queries.
- Add `ApplyTasselliMailTraceId`, opt-in (RFC 0026), a model call that adds the nullable
  column `TraceId` and its index to `mail_outbox`. Every queued mail then keeps the W3C
  trace id of its request, `MailOutboxFilter.TraceId` finds it and
  `MailOutboxEntry.TraceId` shows it. No mail carries the id, and the erasure clears it.
  Apply the migration before the code. A host without the call has no migration, and
  nothing is stored.
- Add `ApplyTasselliNotificationTraceId`, opt-in (RFC 0026), a model call that adds the
  nullable column `TraceId` and its index to `notifications`. A notification then keeps
  the W3C trace id of the request that published it, and a mail made from it takes the
  same id when the outbox has its column. The mail of a digest has none. The erasure
  clears the id on the notifications that it keeps. Apply the migration before the code.
  A host without the call has no migration, and nothing is stored.
- Add `ApplyTasselliWebhookTraceId`, opt-in (RFC 0026), a model call that adds the
  nullable column `TraceId` and its index to `webhook_messages`. A message, a test message
  and a challenge then keep the W3C trace id of their request, and `IWebhookTraceReader`
  finds the deliveries of a request inside one scope. No receiver sees the id. Apply the
  migration before the code. A host without the call has no migration, and nothing is
  stored.
- Add `AddTasselliAuditChainReader`, which lists the audit chains of a stream with
  their state: the last sealed sequence, the entries that wait for their seal, the
  last checkpoint and since when entries are not covered by one (RFC 0026). It is for
  an operators' page behind a permission of your own: Tasselli maps no route. Under
  row-level security give it the new role `audit_status` of the guide; where the
  script of the guide already ran, the guide has the statements that add the role to
  the existing policies. A host that does not call it sees no change.
- Add `AuditEntryQuery.ReasonCode`, and `reasonCode` on the audit entry list and on
  its reveal, which find the acts with one code (RFC 0026). A host that filters by
  code calls `ApplyTasselliAuditReasonCodeIndex()` after `ApplyTasselliAuditTables`
  and generates a migration; without the index the filter is slower, and a host that
  does not call it needs no migration. Upgrade notes: update every node before a
  client sends `reasonCode`, since an older one ignores it and answers, or reveals,
  the page without the filter. An `IAuditEntryReader` of your own has to apply it.
- `AddTasselliValidation` takes options. With `NameFields = true` the failure of a
  validator carries the field it belongs to, such as `lines[0].postalCode`, so a form can
  show it in the right place. Without it the answer stays as it is (RFC 0029).
- Add `ExternalProviderDefinition.UseOwnCallback`, opt-in: a provider of
  `AddTasselliExternalProviders` answers on a return address of its own, which
  `ExternalLoginBridge.CallbackPathFor` gives, and an answer that arrives on another
  address is refused before its code is used. Use it for every new definition, above all
  for those that somebody else supplies. For a provider in use, register the own address,
  turn the option on and then remove the shared address at the provider: until you do, the
  protection is not there. A site on the SvelteKit Kit needs Kit 0.10.0, with
  `oidcOwnCallback` mounted before the option is turned on, and another BFF has to forward
  the new path. A definition that does not set the option keeps its address and its
  fingerprint. For every host that calls `UseTasselliExternalLoginCallbacks`, a request to
  `/auth/external/return/` and 64 lowercase hexadecimal characters now gets the refusal of
  the callback, where the host answered it before, normally with 404 (RFC 0031).
- Fix the `redirect_uri` of an OAuth 2 provider behind `UseTasselliOidcBff` with a
  `PublicPathBase`, in a host that does not call `UseAuthentication` after it. The
  address lacked the path base, so it was not the one that the guide says to register.
  If you registered the address without the path base to make such a sign-in work, add
  the right one at the provider before you update.
- Add the verification of a long audit chain in the background (RFC 0032):
  `AddTasselliAuditVerifications<TContext>` and `MapTasselliAuditVerifications` give
  `POST /audit/{stream}/verifications`, which answers `202 Accepted`, and the routes that
  read and delete it. A worker does the check and the person who started it reads the
  report for 24 hours, with the first 1,000 issues and `issueCounts`.
  `AuditVerificationOptions.MaximumIssues` gives the same cut to a verification from your
  code. Upgrade notes: a host that adopts it calls `ApplyTasselliAuditVerifications` and
  generates a migration; a host that does not sees no change.
- Replace the contracts for reading a mailbox (RFC 0020). `IMailboxReader` now also
  opens one message, its attachments and its original form, and
  `AddTasselliMailboxReader` registers it over the `IMailboxProviderReader` services
  of the host. Reading needs the folder in the new `MailConnection.ReadableFolders`,
  which is empty by default, and listing folders needs the new
  `MailCapability.ListFolders`. `AddTasselliImapMailboxReader` adds the reader for
  IMAP servers: over TLS or a mandatory STARTTLS, to public addresses only unless the
  host says otherwise, without any change to the mailbox and with limits on everything
  the server sends. `AddTasselliGraphMailboxReader` adds the reader for Microsoft 365,
  for a connection with the permission of the application. The guide "Read a connected
  mailbox" shows an import job. Upgrade notes: only a host that wrote its own reader
  is affected. `IncomingMail` is gone, `MailboxReadRequest`, `MailboxReadCursor`,
  `MailboxReadPage`, `MailboxItemKey` and `IMailboxReader` have new shapes, and a
  saved cursor is not valid any more. A host that only sends sees no change.
- Add the recovery after a restore (RFC 0021), in the new packages `Tasselli.Recovery`
  and `Tasselli.Recovery.EntityFrameworkCore`. A command of your host calls
  `IRecoveryRunner`, which ends the sessions and links that came back, holds mail that
  may already have been sent, repeats erasures and revocations from an
  `IRecoveryHistory` that you keep outside the database and records an audit event,
  and no host starts on a database that is behind its generation. It makes no backup
  and works on one database. Upgrade notes: a host that adopts it calls
  `AddTasselliRecovery` in every process, with a history or `WithoutHistory`, sets
  `Environment` and `Generation`, calls `ApplyTasselliRecovery`, generates a migration
  and adds the command; a host that registers nothing sees no change, no new table and
  no check at start. See the guide `recovery-after-restore`.
- A health check, `AddTasselliBackups` in `Tasselli.Recovery`, reports a backup or a
  restore test that is too old (RFC 0021).
- A file check, `AddTasselliFileCheck`, reports referenced files that are missing and
  stored files that nothing references, and never deletes (RFC 0021).
- The erasure report counts as `Unreadable` the provider grants that it keeps because
  the account hash key of their store cannot be read or is missing (RFC 0021). Upgrade
  note: no change to make; a check of your own that reads `Unreadable` now sees these
  rows.
- Send from the Gmail mailbox of a person who gave consent (RFC 0022).
  `AddTasselliConnectedGmail` in `Tasselli.Mailing.Google` adds the transport for the
  new `MailProvider.Gmail`, with the limits, attachments and failures of the system
  sender. The token for the new `MailTokenAudience.Gmail`, with the scope
  `gmail.send`, comes from a consent (below) or from a source of the host. A token
  source that caches can implement the new `IRefusedTokenSource` of
  `Tasselli.Mailing`, and a 401 from Gmail or Graph gives it the refused token.
  Upgrade notes: a host that does not register it sees no change; a `switch`
  expression of yours over `MailProvider` or `MailTokenAudience` without a default
  gets a compiler warning.
- Queued mail can wait for a person (RFC 0022): when a token source sets
  `MailSubmissionException.Hold`, the default classifier tries the mail again every 15
  minutes, or every `MaxRetryAfter` when that is shorter, without spending an attempt,
  and only the first of these tries is logged. A classifier of the host can do the
  same with `MailFailureVerdict.SpendsAttempt = false`. A token source can allow or refuse large Graph mail for each connection with
  `AllowsLargeMessagesAsync`; without an answer `GraphMailOptions.LargeMessages`
  decides, as before. With `LargeMessages` on, a file just under 3 MiB, which always
  failed, is now uploaded; if Graph refuses it, the draft is removed and the mail
  fails with `MessageTooLarge`. Such a mail now needs a token and a draft first.
- Mailboxes that a person connected by consent can send (RFC 0022):
  `AddTasselliMailboxProviders` names the Microsoft and Google clients for mailboxes,
  and `AddTasselliMailboxTokens` turns a stored consent into access tokens for the
  Graph and Gmail transports. It renews them on several nodes without a lock, and
  marks a consent as ended when the provider says so; queued mail then waits up to
  three days (`HoldQueuedMail`). It works with `AddTasselliGraphConnectionTokens` in
  either order. Start refuses a mailbox provider with the id or client id of a sign-in
  provider. A host with its own `IMailboxGrantStore` renews and revokes with
  `MailboxGrants`.
- Consents of connected mailboxes can be stored with EF Core (RFC 0022):
  `AddTasselliMailboxGrants<TContext>()` with `ApplyTasselliMailboxGrants()` adds the
  tables `mailbox_grants` and `mailbox_revocations`, for which the host generates a
  migration. `IMailboxGrantWriter` saves or removes a consent in the transaction of
  the host. A background pass revokes the consents of disconnected mailboxes at the
  provider and renews those that nobody used for 30 days (`RenewIdleAfter`), and a
  subject erasure participant, `tasselli.mailbox-grants`, ends the consents a person
  gave. It works on every database of an `ITenantDatabaseRouter`. A host that does not
  call it sees no change.
- A signed-in person can connect a Microsoft 365 or Gmail mailbox by consent (RFC
  0022): `AddTasselliMailboxConsent<TCompletion>()`, after
  `AddTasselliMailboxProviders`, adds `MailboxConsentFlow` and the callback
  `/auth/oidc/callback/{id}` of each mailbox provider. The host maps two POST routes
  that call `BeginAsync` and `FinishAsync`, decides who may connect which mailbox, and
  saves it in its `IMailboxConsentCompletion`. The person needs a recent sign-in, only
  the browser, person and session that began can finish, and a connected mailbox
  accepts only the same account again. Personal Microsoft accounts are refused. At
  Microsoft the consent can also cover reading (`MailCapability.Read`), for
  `AddTasselliGraphMailboxReader`, and a shared mailbox the person has rights on
  (`MailboxConsentRequest.SharedMailbox`), which the finish opens once before it saves.
  The reader asks the new `IMailAccessTokenSource.AllowsAsync` whether the consent
  covers reading; a source of the host needs no change, and one that passes requests on
  to another passes this one on too. A host that does not call it sees no change. See
  the guide `connecting-mailboxes`.
- `GET /auth/identity/state` says when the session really ends: `session.endsAt` is
  the first instant at which the host refuses it whatever the client does (the
  absolute expiry, the expiry of a restriction or the maximum age of the sign-in), and
  `serverTime` is the time of the server. An idle session can still end earlier.
  Upgrade notes: no change to make, the version of the state stays 2; a client that
  rejects unknown members must accept these two, and a host that builds
  `AuthenticationStateV2` itself sets `EndsAt` and `ServerTime`.
- The recovery after a restore covers mailboxes connected by consent (RFC 0022):
  `AddTasselliMailboxGrants` adds the steps `tasselli.mailbox-grants.keys` and
  `tasselli.mailbox-grants`. A host with a history returns `MailboxDisconnected` for
  each mailbox disconnected, or that lost a permission (large messages or reading),
  since the restore point; its consent ends again and is revoked after the start. Without a
  history every consent stays, and the report counts them and says what to check
  before the start. A copy deletes both tables without a key and without a call to a
  provider. `AcceptIncompleteErasures` also accepts revocations of mailboxes that wait
  for their provider. A host that connects no mailbox sees no change.
- A subject erasure keeps a provider grant, reports `Partial` and asks for a rerun
  when the key store does not answer while the grant is read. Before, it deleted the
  grant as abandoned, and nobody could revoke it any more.
- An error of the host while a connected transport prepares a mail now counts as
  `Unavailable`, so the outbox tries the mail again. It covers the
  `IMailConnectionAuthority`, the SMTP settings source and the token source, for
  Microsoft Graph, Gmail and SMTP, and a cancellation while they are asked. Before, a
  database that did not answer at that moment left the mail in `UnknownOutcome`,
  although it had never been sent. Upgrade notes: no change to make; code that calls
  `IConnectedMailTransport` or a connected transport directly and catches its own
  exceptions or an `OperationCanceledException` there now gets a
  `MailSubmissionException`, and so does an `IMailFailureClassifier` of the host.
- A person who links a Google or Microsoft account now chooses it: a begin with
  `OidcLoginPurpose.Link` sends `prompt=select_account`, so on a shared computer the
  person sees which account they link. `OidcBeginOptions.ChooseAccount`, in a new
  overload of `OidcLoginBridge.BeginAsync` and `ExternalLoginBridge.BeginAsync`, asks
  for the same page at a sign-in, or leaves it out of a link.
  `OidcProvider.SupportsAccountChoice` says which fixed providers have it; Apple does
  not. A runtime provider sends it only when its definition sets the new
  `SupportsAccountChoice`, for OIDC and OAuth. Upgrade notes: linking shows one more
  page at Google and Microsoft; pass `ChooseAccount = false` to keep the link as it
  was. After a link, show which account was linked and a way to undo it. A host
  without links, and a runtime definition that does not set the flag, see no change.
- An account that changes its address confirms the new one apart from the current one.
  `EmailConfirmationService` takes an `EmailConfirmationReason` in the request, in
  `ConfirmCodeAsync`, in `ConfirmLinkAsync` with a subject and in `RevokeAsync`, and
  the message and a confirmed result carry it. `NewAddress` has its own limits,
  `NewAddressAccountLimits` (5 per hour and 10 per day) and `NewAddressLimits` (3 per
  hour and 5 per day), its own one-time purposes and its own audit events,
  `Authentication.EmailChangeConfirmed` and
  `Authentication.EmailChangeConfirmationExhausted`. A request revokes only the
  outstanding confirmation of its reason, a link or a code of one reason is `Invalid`
  for the other, and a confirmed new address revokes the outstanding confirmations of
  the current one. The routes of `MapTasselliEmailConfirmation` confirm a new address
  when the `IEmailConfirmationTarget` sets `SupportsNewAddress` and implements
  `PendingAsync` and `ConfirmedAsync` with a reason; their requests and answers stay
  the same. The subject erasure deletes the limit rows of both reasons. See the guide
  `one-time-intents`. Upgrade notes: a host that changes nothing sees no change, and
  calls without a reason mean `CurrentAddress`, except `RevokeAsync(subject)`, which
  revokes both. A literal `default` as the last argument is still the cancellation
  token. When you move your address change to `NewAddress`:
  - Links and codes sent before are for `CurrentAddress`: they answer `Invalid` on a
    call that expects `NewAddress`, and the routes accept them and give
    `CurrentAddress` with the new address. For as long as `LinkLifetime`, compare the
    address with both the current and the pending one, and do not decide by the reason
    alone.
  - The new limits start from their defaults: if you changed `AccountLimits` or
    `AddressLimits`, set the new pair too.
  - `RevokeForSubjectAsync(subject, EmailConfirmationService.Purpose)` does not reach
    the confirmations of a new address: use `RevokeAsync(subject)`.
  - Pass a new address that waits for its confirmation in the `Logins` of a subject
    erasure.
- `DELETE /auth/identity/factors/{factorId}` answers 409
  `Authentication.LastLoginMethod` when it would take the last passkey of a person
  with no password and no linked provider, as the unlink route already does for the
  last provider. It applies in a host with passkey login that registers
  `ILoginProviderLinks` and does not use email link login. The new port
  `IOtherLoginMethods` tells Tasselli about other ways to sign in; both routes ask it,
  and with it the check covers every host with passkey login. A host that calls the
  service passes its answer to the new overload of
  `StrongAuthenticationService.RemoveFactorAsync`. Upgrade notes: an application where
  people sign in in a way that Tasselli does not know registers the port with
  `services.AddScoped<IOtherLoginMethods, YourLoginMethods>()`; from then on the
  unlink route counts a password or a passkey only while its login is on. A client
  shows a text for the 409: add another way to sign in first. See the guide
  `identity-http`.
- `MapTasselliOpenApi` can publish OpenAPI documents written by hand.
  `OpenApiEndpointOptions.Documents` takes them as JSON or YAML, and they are served byte
  for byte in place of the generated document. `AllowAnonymous` publishes documents and
  page to everybody, in production too. `IsolatedPage` keeps the page to its own origin,
  with a `Content-Security-Policy` and a nonce, and without remote fonts, telemetry or
  assistant. `TestRequests = false` hides the test requests. Everything is off by default:
  a host that changes nothing publishes the same document and page. See
  `host-compatibility`.
- `StrongAuthenticationException.ClientError` translates
  `Authentication.MethodUnavailable`, `Authentication.ClientRejected` and
  `Authentication.CsrfRejected` to a 403, as the Tasselli routes answer them. With
  `UseTasselliExceptionHandler` a route of the host that lets one of them through,
  such as an external registration route, answers 403 instead of 500, and needs no
  filter of its own. A host that catches these codes itself sees no change.
- `MapTasselliImpersonation` also maps `POST /impersonation/{browser|native}/end`, a
  named exit for the staff member. It ends the impersonation of the calling session
  with the audit rows, event and session end of a revocation, clears the browser
  cookies and answers `{ "signInRequired": true }`. The staff member signs in again:
  the staff session was revoked at the start and is not given back. Any other session
  gets 409 `Impersonation.NotActive` and stays signed in. Logout works as before.
- With `AddTasselliAccess`, `TasselliOidcRegistration.RedeemAsync` and `PeekAsync` ask
  the access policy first. When it lets nobody sign in from the address of the
  request, they throw `Authentication.InvalidProof`, and
  `Authentication.AccessPolicyUnavailable` when it cannot be read; the handle stays
  usable and the application creates no account. Before, the refusal came from
  `ContinueLoginAsync`, after the account. That call still judges the rules that name
  roles. An `IAccessPolicyEvaluator` of your own gets a `Login` request without a
  subject here. A host without access sees no change.
- `AuditModelSnapshot.Describe` also takes one entity type and returns the block of that
  record alone, for a test that pins a single record. The whole model is still checked.
- `AddTasselliModuleDbContext<TContext>(key)` registers a module context factory for each
  of several contexts in one container; a module asks for it with
  `[FromKeyedServices(key)] IModuleDbContextFactory`. The registration without a key
  still accepts one context. See the guide `module-persistence`.
- `ReloadWithoutConcurrencyToken()` in `IsAuditedRecord` accepts one audited record that
  has no concurrency token under `DisconnectedUpdates.Reload`. Its old values are read
  from the database as before, and a concurrent change is not noticed. Every other record
  still needs a token. See the guide `audit-trail`.
- Webhooks: `IWebhookSubscriptions.CreateAsync` has an overload with a request key,
  for a caller that may ask twice. The same key and content return the subscription
  that exists, without a new secret; the same key with other content answers
  `Webhooks.Conflict`. It needs no migration, and creates without a key work as
  before. A host with its own `IWebhookSubscriptions` compiles unchanged, and the
  overload throws `NotSupportedException` there.
- The log line of a mail outbox attempt that failed ends with the type of the error,
  also at the last attempt. When the host's own code fails before a send, it is the
  type of the original exception, which the new
  `MailSubmissionException.HostErrorType` carries; a message is never logged. A token
  source that returns null now counts as `Unavailable` for Microsoft Graph and Gmail
  too, as for SMTP: nothing was sent, so the outbox tries the mail again. Upgrade
  notes: adapt a log filter that matches the whole line.
- SMTP: a connection lost or a timeout before the server has asked for the content of
  the mail, such as at `MAIL FROM` or `RCPT TO`, is now `Unavailable` and no longer
  `UnknownOutcome`: nothing was sent, so the outbox tries the mail again. A server
  that asks for a sign-in at that point gives `AuthenticationRequired`. A cancellation
  before the content, such as the `SubmitTimeout` of the outbox, is `Unavailable` too.
  Upgrade notes: code that cancels its own `SubmitAsync` over SMTP now gets a
  `MailSubmissionException` there; `VerifyConnectionAsync` still throws the
  cancellation.
- Audit: a verification whose `ToSequence` is before its `FromSequence` is refused,
  with 400 on the verify routes and an `ArgumentException` from `VerifySourceAsync`.
  Upgrade notes: a caller that asks for `ToSequence` 0 on an empty chain leaves it out.
- Health checks: `AddTasselliDbContext<TContext>` checks the database of one
  registered EF context, for a database that the tenant database router does not know.
  It has the tag `ready` and a timeout of 5 seconds, like `AddTasselliDatabases`. Off
  unless you add it. Upgrade notes: no change to make.
- Mail outbox: when a change that an `IMailOutboxObserver` added cannot be saved, the
  item reaches its final state and the observer is called again later, as when it
  throws. Upgrade notes: no change to make.
- Write endpoints can run a request once with an `Idempotency-Key` header.
  `AcceptTasselliIdempotencyKey("orders.create")` on a minimal API endpoint gives a
  repeat the recorded response, refuses the key for another request with 422
  `Idempotency.KeyReused` and answers 409 `Idempotency.InProgress` while the first one
  runs. A recorded response goes only to the same caller, in the same tenant and for
  the same operation, and is encrypted. Only a 2xx or a 3xx is recorded, and not a
  response to which the endpoint adds a cookie or `Cache-Control: no-store`. When the
  process dies between your change and the record, a repeat runs the operation again
  after `Lease`: save `IIdempotencyFeature.Id` with the change to exclude it. Upgrade
  notes: nothing changes for a host that marks no endpoint. To use it, call
  `AddTasselliIdempotency` and `AddTasselliIdempotencyStore<TContext>`, apply
  `ApplyTasselliIdempotency` in the model, also in that of the tenant databases, and
  generate the migration of `idempotency_requests`. See the guide `idempotency-key`.
- Add `AddTasselliSignedCallReceiver` in `Tasselli.Authentication.AspNetCore` for a
  service that other services of the product call (RFC 0025). The caller signs the
  request with its private key, and the receiver checks it with a file of public keys,
  which it reads again every minute. The whole host answers 401 before routing to
  every request without a valid signature, except the GET and HEAD of `OpenPaths`.
  `RequireSignedCall` names the callers of an endpoint, and the start stops for an
  endpoint without it. `GetSignedCall` returns the caller, the person and the account,
  and `GetSignedCallContext` a small typed record of the product. Only GET and HEAD
  are accepted. `AddTasselliAuditSignedCallActor` makes the person the audit actor. A
  host that does not call these methods sees no change. See the guide `signed-calls`.
- Add the calling side of signed calls between services, opt-in (RFC 0025).
  `AddTasselliSignedCallSigner` gives a service a name and a private key, and
  `AddTasselliSignedCallClient` adds an `IHttpClientFactory` client that signs each
  attempt of a `GET` or `HEAD` for the person of `SignFor`, whom `GetSignedCallPerson`
  takes from the Tasselli session. It sends nothing for a request without a person, to
  another address or with credentials, follows no redirect, and throws
  `SignedCallException` for a 401. `TrustedRootsFile` replaces the system roots, and
  key and roots are read again every minute without a restart. In an impersonation
  `GetSignedCallPerson` answers `Impersonation.ActorRefused` with the action
  `tasselli.signed-call`. `SignedCallTestClient` calls a receiver from your tests. See
  the guide `signed-calls`.
- Add the package `Tasselli.Workflows`, the first part of workflows drawn at run time
  (RFC 0023): the definition of states and transitions with the check of its problems,
  the conditions, and the contracts `IWorkflowRoles`, `IWorkflowVariants`,
  `IWorkflowAccess` and `IWorkflowManagement`. The registration and the store are in
  `Tasselli.Workflows.EntityFrameworkCore`.
- `ValidationError` has a constructor with a code and a description, for a 422 with a
  code other than `Validation.General`.
- A notification can carry its own texts (RFC 0023). A type registered with
  `PublisherTexts()` in place of `Catalog(...)` has no catalog keys, and each
  `InboxPublication` of it brings its title and text by language in `Texts`, one of them
  in the default locale. The limits of the texts, preferences, digests, realtime and mail
  are those of any type. A publication without texts for such a type, or with texts for a
  type with a catalog, throws `ArgumentException`. No table changes, and types with a
  catalog behave as before. On such a type the catalog properties of `NotificationType`
  are empty strings and its `PublisherTexts` is true. See the guide `notifications`.
- Add the package `Tasselli.Workflows.EntityFrameworkCore`: workflows drawn at run
  time move the entities of a host (RFC 0023). `AddTasselliWorkflows` declares the
  entities and what a definition may use, `AddTasselliWorkflowStore<TContext>`
  registers the store, and `IWorkflows` shows the transitions of an entity and makes
  them in the context of the caller. A move is saved with everything else in that
  context, and of two moves at the same time one gets `Workflows.Changed`. A save that
  sets a state without its workflow throws, and so does the save of a move where a
  failed save could leave rows behind: in a transaction with
  `Database.AutoSavepointsEnabled` off or, on SQL Server, `MultipleActiveResultSets`
  on, in a `TransactionScope`, after `Database.EnlistTransaction`, and with
  `AutoTransactionBehavior.Never`. `SeedAsync` publishes the first version, and
  `IWorkflowManagement` holds the drafts, their problems, publishing and the earlier
  versions. The new package `Tasselli.Workflows.AspNetCore` gives an editor the same
  over HTTP: `MapTasselliWorkflows` maps the routes, which need an `IWorkflowAccess`
  of the host, and returns the route `Publish` for a step-up or a confirmation. With
  the audit trail registered, a seed, a publication and `RemoveScopeAsync` write an
  entry and need an actor, so a job opens `IAuditScope.RunAs`; an audit partition
  resolver gets `Scope`, `Kind` and `Variant` as values. A transition can also notify
  people and roles, send mail to an address of the entity and publish a webhook, when
  the kind declares `Notifications`, `Mail` or `Webhook` and the host registered that
  feature; what it adds is saved with the move or not at all. The person who made the
  move is told nothing, and a recipient that is empty, or whose address the mail
  outbox refuses, is skipped and counted in `tasselli.workflows.recipients.skipped`.
  One notify effect tells at most 1,000 persons, a role counting as none of them, and
  a move with more fails; the notifications of a move do not spend
  `NotificationOptions.PublishBudget`, and go through the writer of Tasselli: an
  `INotificationWriter` that the host replaced or decorated does not see them. With
  the audit trail each move, start and placement appends an entry with the states, the
  transition, the version and what admitted it; the context must map the audit tables.
  An entity whose key the database makes gets no such entry before its first save,
  only the captured one if it is an audited record. A host that registers nothing sees
  no change. Upgrade notes, for a host that uses it: map the tables `workflows` and
  `workflow_versions` with `ApplyTasselliWorkflows` and each state with
  `HasWorkflowState`, and generate the migration. The state becomes a concurrency
  token, so every other save of the entity can meet `DbUpdateConcurrencyException`.
  Call `AddTasselliWorkflowStore` before `AddTasselliTenantRows`.
- `InteractiveSessionOptions.MaximumSessions` counts the live sessions of a person in
  one application, not in all of them. Upgrade notes: no change to make.
- A used refresh token is recognized until its session ends, not only for its idle
  time. Upgrade notes: its row stays that long, so the token table grows.
- Of several impersonations started together from one staff session one starts; the
  others answer 401 `Authentication.InvalidSession`. Upgrade notes: no change.
- Endpoints authorized only by an `IAuthorizationRequirementData` are under the
  antiforgery gate. Upgrade notes: send the token or `DisableAntiforgery`.
- In a staff impersonation the writes of `MapTasselliNotifications` answer 409
  `Impersonation.ActorRefused`. Upgrade notes: hide them there.
- `CredentialActor.Impersonator` names the staff member of an impersonation, and
  `CredentialService.IssueAsync` then answers 409. Upgrade notes: set it where you
  allow impersonation.
- `ApiKeyRecord.Revoke` accepts an instant before the creation of the key, from a node
  whose clock is behind, and records the creation. Upgrade notes: no change to make.
- Action confirmation reports a refused ticket once an hour for each person and action
  on each node, and writes its audit row once an hour for each session and ticket.
  Upgrade notes: no change to make.
- A typed confirmation phrase is compared without the characters that nobody sees,
  such as zero-width ones and soft hyphens. Upgrade notes: no change to make.
- A webhook id with a part after a dot that reads as a unix time, such as
  `order.1799999990`, is neither signed nor accepted. Upgrade note: a host or a sender
  that makes such ids changes their form; the ids of Tasselli are not affected.
- The guarded HTTP client always refuses the addresses of cloud services
  168.63.129.16, fd00:ec2::/32, fd20:ce::254 and fd00:c1::a9fe:a9fe, and tries the
  next address when the system lacks the family of one.
- Webhooks: scopes share a full fan-out page, a URL check gives up on a name after 5
  seconds without an answer, and a management request that is not UTF-8 answers 400.
- Access policies, webhooks and notifications compare the tenant or scope of a stored
  row exactly. A write that meets the row of an id differing only in case or spaces at
  the end fails, and so does a read of access rules or notification settings;
  `PurgeScopeAsync` removes only its exact scope. Upgrade note: check that the stored
  tenant ids and scopes have the exact form the host sends.
- After a failed read of the access policy of a tenant, its requests get the same
  answer for 2 seconds before the store is read again.
- A rendered mail subject longer than 500 characters is cut instead of failing.
  `LocalizedMailTemplates.MaximumSubjectLength` is 500, the limit of every transport.
- Add the opt-in `SealMailPassword` and `OpenMailPassword`: a stored mail password is
  used only for the server it was saved for. Seal each stored one once (mail setup).
- A mail that breaks the rules of a mail is `Rejected`, and its outbox item `Failed`.
  Upgrade notes: `SubmitAsync` of our transports threw `ArgumentException` for it.
- Every line break in the text and the HTML of a mail is sent as CR LF.
- With `TemplateOutputKind.Html`, the characters `&`, `<`, `>`, `"` and `'` in the
  names of the fields are escaped like the values when a template prints them.
  Upgrade notes: remove `html.escape` from a name, and compare one with `&amp;`.
- A confirmed new address also revokes the login and reset links mailed before it.
  Call `RevokeForSubjectAsync(subject)` too, after your code moved the address.
- A request for a reset or login link counts on the network limit also when the login
  cannot exist, for example an empty one, and can then answer 429.
- A password login, change or reauthentication refused because every verification is
  busy gives back its attempts, except the one of the network.
- A sign-in through a fixed provider goes on when the node that began it has a clock
  up to 30 seconds ahead. Upgrade notes: an `IOidcLoginIntentStore` of your own gets a
  second `TryConsumeAsync` for the same intent, with `now` 30 seconds later, each time
  the first one finds none: do not count attempts or record `now` there.
- Add `PasswordCredentialOptions.ResetRequiresPassword`, opt-in: an account without a
  password, such as one that signs in only with a passkey, gets no reset link.
- `Email.Create` refuses control and invisible characters, a final line break and
  `<>,;`. Upgrade note: look for stored addresses with them if you read them with it.
- Upgrade note: an OAuth 2 driver with `AllowPkceDisabled` stops the start. Remove it
  and set `UsePkce = true`. The binding changes: see the guide of runtime providers.
- A refused sign-in through a runtime provider logs its provider, its tenant and one
  fixed reason, never what the provider sent.
- The callback of a fixed provider reads at most 32 KiB of a body, also when the
  request does not name its length.
- The guide of native apps ties the attestation of a device key to its public key. If
  your verifier follows it, change it and the app; it can accept both for a while.
- Upgrade note: the audit trail refuses an interceptor's save before the entries of
  generated keys, and an owned value without its owner (`Audit.DisconnectedUpdate`).
- An audit CSV skips only entries under a verified retirement and marks every formula.
  Upgrade note: `AuditChainVerifier.VerifyAsync` reports unsigned entries.
- The recovery after a restore says how many events the history has and how recent it
  is, and warns when it ends long before the stop (RFC 0021).
- `EfUpsertMap.Owner` refuses a batch whose key matches a row of another owner, and
  `EfRepositoryBase.AddAsync` returns a saved entity when a handler fails.
- A host with a key certificate warns at start, and `AddTasselliKeyRing` is
  `Degraded`, while the current Data Protection key is stored in clear.
- `RequiredScopes` of an MCP tool is checked when the binder sets
  `McpCaller.GrantedScopes`. Upgrade notes: without it the check stays yours.
- The API reference page answers 404 for a document that is not published.
  Upgrade notes: no change to make.
- One session holds at most 200 hub connections in a process and one person 1000.
  Upgrade notes: raise `MaximumConnectionsPerSession` or `MaximumConnectionsPerPerson`.
- Mail of mandatory notifications leaves before the rest of a large group;
  `MandatoryTemplateKey` lets an outbox lane name it. Upgrade notes: no change.
- A digest leaves out a type turned off since, and asks the new
  `IInboxAccess.VisibleDigestItemsAsync`. Upgrade notes: no change to make.
- The erasure of notifications and mail previews also finds a name in the form that
  they store, without the characters that nobody sees. Upgrade notes: no change to make.
- Presence reads at most two entries of each person for one resource.
  Upgrade notes: do the same in an `IPresenceStore` of your own.
- A restricted session answers 404 on the presence routes, also under a group with
  `AllowRestrictedSession()`. Upgrade notes: no change to make.
- The usage memory returns to `MaximumEntriesPerScope` after every insert.
  Upgrade notes: do the same in the `TrimAsync` of an `IUsageStore` of your own.
- A JSON body with half a character answers 400 in presence, notifications, search,
  usage and webhooks. Upgrade notes: no change to make.
- A signal more severe than the first of its hour raises its own alert, and one that
  names only an account is grouped by it. Upgrade notes: expect more alerts.
- Each alert sink is served on its own, the most severe alerts first. Upgrade notes:
  no change to make.
- A security drill fails when it cannot make its decoys or no step passed. Upgrade
  notes: a pipeline that runs `tasselli-drill` may now see exit code 1.
- Issuing an API key keeps one connection open, so SQL Server outside Windows is never
  asked for a distributed transaction. Upgrade notes: no change to make.
- Add `AddTasselliTenantDatabaseSource`, opt-in, for a host with a database for each
  tenant that keeps its own list of tenants and opens its own contexts (RFC 0017). It
  writes `ITenantDatabaseSource`, and Tasselli runs the router over it: every read of
  the list is checked, work runs in the frame of its tenant and a refused opening stops
  one database until the next pass. `Tasselli.Tenancy.EntityFrameworkCore` now
  references `Tasselli.Application`. Upgrade notes: a host that had its own
  `ITenantDatabaseRouter` moves its queries and its opening code to the source, keeps
  suspended tenants in the list, adds the work hints to its own contexts and keeps its
  indexes; a host that does not call it changes nothing.
- `IWorkflowWriter` publishes and seeds a workflow in the context and the open
  transaction of the caller (RFC 0023), so that a new tenant and its workflow commit
  together. It saves the pending changes of the context first, and a lost race is an
  error. See the guide `workflows`. Upgrade notes: no change to make.
- `WorkflowException.UnmetConditions` says which conditions of a transition are not
  met: path, field and operator, never a value (RFC 0023). The HTTP answer stays as it
  is. Upgrade notes: no change to make.
- A transition of a workflow can say with `override` who may make it although its
  conditions are not met, by writing a reason (RFC 0023). `IWorkflows.MoveAsync` has an
  overload with the reason, `WorkflowTransitionView.CanOverride` says who may pass, and
  the reason is kept in the audit entry of the move, or the move is refused. It needs
  the audit trail: without it such a definition is not published. See the guide
  `workflows`. Upgrade notes: no change to make; a class of yours that implements
  `IWorkflows` adds the overload.
- A requested login or reset link works only while its login resolves to the account:
  a reset link now keeps that login. Upgrade note: the resolver must find it at use.
- In a typed confirmation phrase every run of white space, a no-break space included,
  counts as one plain space on both sides. Upgrade notes: no change to make.
- `Email.Create` also refuses `():"\`, a second `@` and more invisible characters.
  Upgrade note: look for stored addresses with them if you read them with it.
- A row of the host's own list of tenants that breaks a rule is left out and the
  others keep working (RFC 0017). Its tenant gets `TenantUnavailableException`, the
  health check is Degraded, and an erasure reports its database as `Failed`. Upgrade
  notes: no change to make; put unique constraints on the index and the lower-case id.
- Security signals that name only an account raise at most a tenth of the alerts of
  their severity for each rule and hour, and as many update alerts, then one summary.
  Upgrade notes: no change to make; every signal is still stored.
- An upsert writes a warning, once for each entity and key type, when the entity has
  a `TenantId`, the key does not name it and `EfUpsertMap.Owner` is not set. See the
  guide `tenant-isolation`. Upgrade notes: set `Owner` where it warns.
- An inbox compares the keys of the reader's groups exactly, also on a database that
  ignores case. Upgrade notes: no change to make when `IInboxAccess` answers a group
  key as it was published.
- After a save that did not accept its changes, every other save of an audited context
  in that transaction is refused when a record has a database-generated key. Upgrade
  notes: roll back that transaction instead of saving again.
- A confirmation phrase with a Unicode noncharacter no longer fails: the character is left
  out on both sides. Upgrade notes: no change to make.
- The start fails when `AddTasselliIdentity` would undo a password setting made before it.
  Upgrade notes: move the settings that the error names to
  `TasselliIdentityOptions.Password`.
- A hub connection opened with an API key closes within `ReauthenticationInterval` of the
  end of the key, 60 seconds by default, and at its expiry on a hub mapped with
  `MapTasselliRealtime`. `CredentialIdentity` and `ApiKeyIdentity` have `ExpiresAt`.
  Upgrade notes: an admission check of yours runs again for each open connection. Return
  `Unavailable` when it cannot answer: an `AdmitAsync` that throws closes the connection.
- The Tasselli routes with a rate limiting policy log a warning, once per policy, when
  they are served without `UseRateLimiter`. Upgrade notes: call it after `UseRouting`.
- Create a webhook subscription on SQL Server without an error when several creates
  run at once: the read of the new subscription is now part of the attempt that
  Tasselli repeats after a deadlock.
- Updating, enabling or disabling a webhook subscription reads the result before the
  commit: when that read fails, nothing is changed and the call can be repeated.
- On SQL Server, creating a webhook subscription or adding an API key no longer leaves the
  pooled connection at `SERIALIZABLE`, where later reads of the host could hold more locks
  than they need.
- On PostgreSQL, API keys created at the same moment for one consumer no longer fail with a
  database error: the ones that lose wait a moment and are tried again, and get
  `ApiKeys.ActiveKeyLimitReached` when no room is left. When every attempt loses,
  `IApiKeyManager.IssueAsync` creates nothing and answers the new conflict
  `ApiKeys.IssuedConcurrently`; try again. Inside a `TransactionScope` of the host the
  error still reaches the host, which repeats its own transaction.
- Webhook subscriptions created at the same moment in one scope wait a moment before they
  are tried again, so `Webhooks.Conflict` is rarer, also for calls that repeat one request
  key.
- `Tasselli.Documentation` resolves and checks a link whose text goes on to the next line;
  before, the page kept `doc:` as its address. Upgrade notes: a bundle with a wrong link of
  this kind is now refused.

## 0.39.2 (2026-12-24)

An upgrade from 0.39.1 needs no migration. Read the upgrade notes first: a host with
a mistake in its audit rules, or with `Keys` or `Validator` beside an
`IApiKeyResolver`, no longer starts.

- Security: `Protect` and `Exclude` in the audit trail hold for everything an entry
  stores below their property: the fields of an owned or complex type and the elements
  of an owned collection, which were stored in clear. The rules of a base type hold for
  its derived types, and the stricter of two rules wins. Entries already written keep
  their values: look in `audit_entries.Payload` for fields whose name starts with the
  path of a rule plus `.` or `[` and that have no `capture`.
- Upgrade notes for the audit rules: `AddTasselliAuditTrail` now checks the model when
  the host starts, and a mistake that only the first save showed stops the start. A rule
  that covers no stored field, or that covers a key made of a text, a date or an enum,
  is refused. A `Protect` rule without an `ISecretProtector` is a warning. A host that
  only seals needs the same `DisconnectedUpdates` as the hosts that save. The check runs
  once the hosted services have started and builds the model, so the start can take up
  to 10 seconds longer, and entries with more encrypted fields are larger.
  `AuditModelSnapshot.Describe` shows a refused rule in a test, before you deploy.
- Security: limit the TOTP codes of a step-up, an action confirmation and an account
  change per session and per subject, with the values of `SecondFactorPairLimit` and
  `SecondFactorSubjectLimits`. Past them the answer is 429
  `Authentication.AttemptsExceeded` with `Retry-After`. A host without an
  `IAuthenticationAttemptLimiter` has no limit and logs one warning at start.
- Security: an email confirmation is void once the credentials of its account change, as
  a reset link is. One sent before the upgrade answers `Invalid` for an account that has
  set a password or changed a factor: the user asks for a new one. In a sign-up, send it
  after the password is set.
- Security: limit password logins per account as well as per login, with the values of
  `LoginNameLimits`, so several logins of one account no longer add up. While the
  account is full, its right password is answered as a wrong one.
- Security: runtime external login refuses a response whose `iss` is not exactly the
  issuer of the provider, a final slash included, or that has none when the discovery
  document announces it. A proxy that drops `iss` from the callback breaks the login
  with such providers, Google among them.
- Security: an API key scheme that sets `Keys` or `Validator` beside a registered
  `IApiKeyResolver` ignored them and accepted every key of the registry. Now the host
  does not start: remove them from the scheme that the message names, and require a
  scope or a role on its endpoints.
- Fix the audit sealer when one chain fails: it goes on with the other chains and runs
  its maintenance, and the log names the chain. Pending rows that match no entry are
  removed whatever their date, so the first run can raise
  `tasselli.audit.pending_rejected`. A chain that has seals or checkpoints and lost its
  head row fails until the row is restored: the sealer no longer creates it again.
- Add the gauge `tasselli.audit.oldest_pending_age`, how long the oldest audit entry has
  waited for its seal. Move an alert on `tasselli.audit.seal_lag` to it: that one
  records nothing while the sealer stands still.
- Verifying an audit chain without entries answers `Unauthenticated` instead of valid. A
  check of `IsValid` on a partition that is still empty now fails.
- Verifying an exported audit file reports `ContentAltered` for lines, members and
  revealed values that no hash or signature covers. A file changed by hand after the
  export now fails.
- The contracts and the guides say that a login link goes to the address stored for
  `Subject`, never to the `Login` that was typed, and that
  `PostLoginContext.EmailLinkLogin` is that typed text and proves no address. Check your
  mailer, your resolver and a post-login hook that marks an address as verified.
- Fix critical alert mails that other alerts could hold back: they have an hourly count
  of their own. A node sends up to twice `MaxMailsPerHour`. One decoy can raise ten such
  alerts in an hour, so set the limit higher than that.
- Store one signal per client network and hour for a decoy credential and for the
  expected action header, so a repeated request no longer fills the queue. The count of
  these alerts no longer grows with repeats.
- Fix the subject erasure of mail: it also clears the rendered subject in the delivery
  log, and the `CorrelationKey`, `Context`, `SupersedeKey` and `DeduplicationKey` of the
  mail it keeps, in the columns that the host maps. Rows that an earlier version erased
  keep them until the retention: find them by the recipient `erased@erased.invalid`.
- Fix a mail that failed because of a control or invisible character in a value of its
  subject: the character becomes a space.
- The guides say what to check before you connect to a customer's mail server, who may
  edit a mail template and how to preview it with a time limit.
- Fix the webhook retry when an endpoint answers `Retry-After`, which could shorten the
  delay: the longer of the two holds, up to one hour. The pause of a subscription grows
  with its own failures in a row, and after a pause the deliveries with the fewest
  attempts go first, so an endpoint that refuses some events still gets the others.
- Upgrade notes for the webhook retry: a failure no longer rewrites the due time of the
  deliveries that wait, so `oldest_age` can jump when an endpoint answers again after a
  long failure. An endpoint that refuses some events gets more retries of them. Attempts
  in flight together count as one failure, so with a short `DisableAfter` a subscription
  can be disabled later, never earlier.
- Fix `IBatchUpserter` for a key of several columns, which could not be translated to
  SQL. A table shared by tenants needs the tenant in `KeySelectorExpr`: `scope` limits
  the rows that are read first, not the rows that a key can match, so a key without the
  tenant still updates the row of another tenant. A key that is compared by reference,
  an array or a class that does not override `Equals`, such as a typed id without it, is
  refused before any write, also as a part of the key. An import with such a key only
  ever inserted rows.
- Stop rendering a queued mail after 30 seconds, and a regular expression of a template
  after one: the item ends `Failed` with `RenderFailed`. A database, timeout or I/O
  error of the renderer is still retried. Mail with the same slow variant, or the same
  `Context` when the renderer names no variant, stays `Pending` without spending an
  attempt for a minute, then twice as long each time, up to an hour. After a rendering
  of more than five seconds it waits a minute. Any other text never waits.
- Upgrade notes for the mail renderer: the outbox goes on without one that ignores its
  token, and four such texts stop the rendering of their sender, sixteen that of the
  node. A renderer that always takes more than five seconds is held to about
  `Parallelism` mails a minute for each variant or `Context`. A renderer can be asked
  again for an item that waited. It and the locale resolver have a service scope of
  their own, no longer shared with the transport. Searches in a template no longer
  follow the culture; `array.sort` still does. No rendering starts after a host stop.
- Mail senders take turns in a batch, and a sender whose sends time out three times in a
  row is paused, so the server of one customer no longer delays the others. The order
  inside a batch changes.
- Every webhook scope with due deliveries gets its turn within one round, and a delivery
  check that fails delays its own scope only, for up to 10 minutes.
- Clear the plaintext copy that `DataProtectionSecretProtector` makes to protect binary
  secrets, also when the protection fails, and a decrypted binary secret that it refuses
  because it is over the caller's bound.

## 0.39.1 (2026-12-23)

An upgrade from 0.39.0 needs no change in the host and no migration.

- Fix a recorded use that answered `Usage.Unavailable` on SQL Server although it
  was stored. When one person used several items at the same moment with the scope
  at `MaximumEntriesPerScope`, two trims could deadlock and one request failed. The
  refused trim is now left to the next use that adds an item.
- Fix the mail outbox and the security alerts after a SQL Server deadlock on a host
  without a retrying execution strategy. A deadlocked claim ended the whole pass,
  and a deadlocked write after a send was not tried again: the mail could end as
  `Unknown` although it was accepted, and the alert could be delivered twice. The
  claim now loses that row only and the write is tried again, as is a deadlocked
  flush of security signals.

## 0.39.0 (2026-12-23)

- Add opaque tokens bound to a typed record (#31). `OpaqueTokenProtector<T>` in
  `Tasselli.Security.DataProtection` issues an encrypted, URL-safe token with a
  purpose, a version, an expiry of at most 365 days and an `OpaqueTokenBinding` to
  its owner, and reads it as `Valid`, `Expired` or one generic `Invalid`.
  `ProtectedCursor<T>` uses it for the cursor of a `CursorRequest`; an expired
  cursor fails with `Pagination.CursorExpired`. The tokens are not single use and
  cannot be revoked one by one. The unsubscribe links and the audit entry cursor
  keep their formats, and a host that does not use the new types sees no change.
- Add `AddTasselliGraphConnectionTokens`, an opt-in source of app-only Microsoft
  Graph tokens for each mail connection (RFC 0019). The host opens the credential
  of a connection with `IGraphConnectionCredentials`; Tasselli requests, caches and
  renews the token, keyed by database, connection and revision. The host must raise
  the revision when the credential changes. `GraphConnectionTokenCache.Forget` drops
  the token of a disconnected mailbox. A host that does not register it sees no
  change.
- Add `AddTasselliGraphConnectionVerifier`, an opt-in check of app-only Graph
  connections that sends no mail, and `MailConnectionVerification.Scope`, which says
  what a check confirmed. `Credentials` does not mean that the application may send
  from the mailbox. The SMTP check sets it when it authenticated.
- Add mail template variants, opt-in (RFC 0019). A host gives a
  `MailTemplateVariant` when it renders and answers with its own texts through
  `IMailTemplateVariants`, registered with `AddTasselliMailTemplateVariants`; the
  common template is used where it has none. Tasselli does not read the value and
  puts it in the cache key. In the outbox an optional `IMailOutboxVariantResolver`
  chooses the variant of an item. No table changes, and a render without a variant
  works as before.
- Add the device key approval (#48): a person whose factor is a device key
  finishes a browser sign-in, step-up, action confirmation or account change
  from the native app, which scans a QR code, takes a two-digit number and signs
  with its key, while the browser polls. It is the method `deviceKeyApproval`,
  registered with `AddTasselliDeviceKeyApprovals`, off by default and allowed
  per subject or tenant by `AllowedFactors` with both `DeviceKey` and
  `DeviceKeyApproval`. It is MultiFactor, never phishing resistant, and it can be
  relayed in real time. It needs `AddTasselliDeviceKeys` and
  `AccountChange.Mode = FreshFactor`, and while it is registered no subject or
  tenant gets the `Session` mode. It adds two step-up, two browser login and four
  app routes, the codes `Authentication.ApprovalMismatch`, `ApprovalRefused` and
  `ApprovalExpired`, three `tasselli.device-key-approval.*` signals and two
  `tasselli.device_key_approval.*` counters. No table and no migration. A host
  that does not register it sees no change (RFC 0011).
- Upgrade notes for the device key approval: `StrongAuthenticationMethods` gains
  `DeviceKeyApproval` (32) and `AuthenticationPurpose` gains `DeviceKeyApproval`.
  `IStrongAuthenticationStore` gains `UpdateChallengeAsync`, which a host store
  must implement before it registers approvals. A custom
  `IStrongAuthenticationAuthority` that builds its own policies must include
  `DeviceKeyApproval` in the browser's login and step-up methods, or the approval
  answers `MethodUnavailable`. `factorElsewhere` is no longer set on a browser
  where the approval is allowed. Enable the method only with a front end that
  already knows it: one that drops an unknown method leaves a person whose only
  method it is with nothing to do. When only a tenant rule asks MFA of a person
  with only a device key, the browser login does not ask for the approval: see
  the strong authentication guide (RFC 0011).
- Add `TasselliAccessOptions.EvaluateEveryRequest`, off by default (RFC 0002). The
  source blocks, the host country lists and the host rules of the `Refresh` point
  then apply to every request a Tasselli session authenticates, so a stolen session
  or access token is refused at once outside the zone. A refused request answers 403
  `Authentication.AccessDenied` and nothing is revoked; a policy that cannot be read
  answers 503. Sign-out stays reachable. Tenant rules and API credentials are not
  part of it. People who change network are refused until they return: read the
  costs in the conditional access guide first. No table changes, and a host that
  does not set the option sees no change.
- Fix a deadlock on SQL Server between `EfActionLimiter.PurgeAsync` and
  acquisitions of the same expired keys, which could make an attempt, such as a
  sign-in, fail with a database error. The purge now deletes one row per
  statement, so a large backlog takes longer.
- Security: the guarded HTTP client, outbound webhooks and the client of runtime
  external providers no longer download a missing issuer certificate. On Linux, and
  where the platform does it, the server's certificate chose that URL and the request
  did not pass the address rule, so a server could make the host send a GET request
  over plain HTTP to an internal address. Upgrade note: a server that does not send
  its intermediate certificates is now refused.
- Add `GuardedHttpOptions.ExclusiveTrustedRoots` (#38): the root certificates of a
  private certificate authority that one guarded client trusts. They replace the
  system roots for that client. The host name, dates and usage are still checked, the
  server must send its intermediates, and the address rule is unchanged. A client
  without the option sees no change (RFC 0012).
- Add `GuardedHttpTestClient` (#40), which creates the guarded client for a product's
  tests. It resolves only the names the test lists and connects only to one port of
  127.0.0.1, with every rule on. No option or registration selects it (RFC 0012).
- Add `AddTasselliIdentityCleanup`, an opt-in background cleanup of expired login
  continuations, one-time intents, provider login intents and action limits, from
  the stores the host registered. `IdentityCleanupOptions.Interval` is 15 minutes
  by default. One-time intents go `OneTimeIntentRetention` after their expiry, one
  day by default. A store that fails is counted on
  `tasselli.identity_cleanup.failures` and the others still run. A host that calls
  `PurgeAsync` itself needs no change.
- Fix a possible deadlock between `EfOneTimeIntentStore.PurgeAsync` and a new email
  confirmation of a person whose last one had expired. The purge now deletes one
  row per statement.
- Fix the same possible deadlock on SQL Server between `PruneSessionsAsync` and the
  renewal of an expired challenge, which only device key approvals do. The prune
  also no longer deletes a challenge renewed after it read the expired ones.
- Add `AddTasselliWebhookQueueMetrics`, opt-in gauges of the outbound webhook queue:
  deliveries by state (`due`, `later`, `leased`), how long the oldest due one has
  waited, messages not fanned out yet and their age, and subscriptions by state and
  reason. A sampler reads each database at an interval, one minute by default, and
  the gauges report nothing when its last sample is too old. Every node reports the
  same queue, so aggregate with `max`. No table or index changes, and a host that
  does not register it sees no change.
- Add the package `Tasselli.Testing`, for test projects only (#36): `ManualClock`,
  the `PostgresFact` and `SqlServerFact` attributes, which skip a test when
  `TASSELLI_TEST_POSTGRES` or `TASSELLI_TEST_SQLSERVER` is not set, and
  `TestDatabase`, which makes a unique database name and its connection string. It
  depends on `xunit.extensibility.core` 2.9.3 and on no database provider, and does
  not work with xunit v3. No other package depends on it. The deadlock helper of
  the issue is not included, because it needs EF Core.
- Document row-level security on PostgreSQL for the webhook tables: the roles of
  the application, of the process that delivers and of the inbound receipts,
  their rights and policies, and how the application sets the scope. It is
  optional and changes no code. A subject erasure must then run with the role of
  the delivery process: with the application's role it reports `Done` and deletes
  too few rows, or none.
- Fix `dotnet ef migrations add` and `dotnet ef dbcontext optimize`, which failed on
  a model that calls `IsAuditedRecord`. The model snapshot gains a fixed marker for
  each audited type and no migration operation, so a `!EF.IsDesignTime` guard around
  the call can go. A compiled model still cannot hold the audit settings: every
  `SaveChanges` with one throws `InvalidOperationException`.

## 0.38.0 (2026-12-22)

- Require EF Core and the .NET packages 10.0.16. In EF Core 10.0.15 one of the
  first queries after a start can fail with "The model must be finalized" when
  two requests arrive together (dotnet/efcore#39214).
- Update the other dependencies: FusionCache 2.10.0, MailKit and MimeKit 5.2.0,
  Scriban 7.7.0, Microsoft.IdentityModel.Validators 8.25.0, OpenTelemetry
  1.22.0, Serilog.Sinks.Console 6.1.2 and Serilog.Formatting.Compact 3.1.0.
- Add two opt-in health checks (#33): `AddTasselliDatabases` connects to every
  database of the registered `ITenantDatabaseRouter`, and `AddTasselliKeyRing`
  reads the Data Protection keys and decrypts the current one. One tenant
  database that is down gives Degraded, not Unhealthy.
  `Tasselli.Tenancy.EntityFrameworkCore` and `Tasselli.Security.DataProtection`
  now depend on `Microsoft.Extensions.Diagnostics.HealthChecks`.
- Add `AddTasselliConnectionLimitCheck<TContext>`, an opt-in check that compares
  once at start the connections the pools of all instances can open with the
  limit of the server, and logs a warning when they can exceed it. It reads the
  limit from PostgreSQL; other providers need `ServerConnectionLimit`. A host
  that does not register it sees no change.
- Fix the sessions elevated with a device key (since 0.35.0): the store saved
  the elevation but refused to read it back, so every later request, refresh and
  logout of that session failed. Sessions already elevated this way are readable
  again after the upgrade.
- Fix the signal store and the webhook store under a retrying execution strategy
  (`EnableRetryOnFailure` on Npgsql or SQL Server): the signal flush, the alert
  window close, the webhook fan-out, the mark of an attempt, auto-disable, test
  messages, redelivery, recovery and every subscription change opened their
  transaction outside the strategy, which refuses it, so each of them failed.
  They now run inside `CreateExecutionStrategy()`, and a retry starts again from
  a cleared tracker. Under a retrying strategy a commit whose acknowledgement is
  lost runs again, as a session commit does: a secret rotation can leave one
  more secret, which expires with the overlap, and a delete can answer
  `Webhooks.NotFound`.
- A password login through the Tasselli login route sends fewer database
  commands. The action limiter locks each row once, without locking a row it has
  just inserted again, reads the locked rows in one query and writes them in one
  `SaveChanges`; EF no longer adds its savepoints inside the transactions
  Tasselli opens; a commit that keeps the account's passkey and device key ids
  leaves the credential index alone; and the login flow reuses the account read
  of the password check and builds the reserved continuation instead of reading
  it back. On SQLite, a correct password with its limit rows in place takes 28
  commands instead of 41 and 8 transaction commands instead of 12, and a first
  wrong password 15 and 6 instead of 23 and 14. A provider that batches
  statements sends the limit writes as one batch. A wrong password and an
  unknown login still send the same commands. `EfActionLimiter` now writes
  through `SaveChanges` on the context it is given, so that context's
  `SaveChanges` overrides and interceptors run on every acquisition.
  `IStrongAuthenticationStore.TryCommitAsync` documents that a commit changing a
  factor must raise `CredentialVersion`.
- The Tasselli password login route stores no login continuation when the
  password alone signs in, because the route never returned its token. That
  saves three commands, each with its own commit, already in the counts above.
  `LoginFlowService.StartAsync` called by a host still stores one. With
  `EfAuthenticationAttemptLimiter` on a database other than SQLite, the route
  gives the login name attempt back beside the rest of the login and waits for
  it before it answers. A login then uses a second pooled connection for a
  moment, so contexts of the `IDbContextFactory` must not share a connection or
  request state that is not safe for concurrent use. A host's own
  `IAuthenticationAttemptLimiter` is awaited in line as before.
- `AddTasselliCache` uses the default `IFusionCache` the host registered with
  `AddFusionCache` and adds a local one only when there is none. Before, a host
  that registered its own cache first lost its configuration (default duration,
  distributed cache, backplane) without an error.
- A chain the audit sealer refuses to sign no longer keeps other chains
  unsigned: the scan passes over it and goes on with the chains behind it, and a
  refusal in a source passed to `SealAsync` or `CheckpointAsync` no longer holds
  back the same chain id of another database. Such a chain is verified again on
  every call.
- A logout whose session was pruned or ended by another request meanwhile
  succeeds and clears the browser cookies instead of answering 500 or 401, and
  with the EF store it does not report the end of an impersonation a second
  time. A session that ended meanwhile and tries to end another is refused with
  `Authentication.InvalidSession`. `PruneSessionsAsync` checks the expiry again
  when it deletes, so it keeps a session a refresh has just extended.
- An authenticated request with the default principal source and the EF stores
  sends one Tasselli query instead of two: the session query also reads the
  factor summary of the account. Every request still reads the store, so a
  revocation, a block or a factor change applies to the next one. A session
  refresh sends three commands fewer: 5 instead of 8 on a provider that batches
  the writes, 8 instead of 11 on SQLite. A logout sends one fewer.
- A second factor, a passkey step-up, a device key and the redemption of a proof
  no longer check the credential index when the account's passkey and device key
  ids stay the same. A discoverable passkey login finds its account in one
  query, and a password reset or email login link is read once.
- `PruneSessionsAsync` clears the retry window of a used refresh token with its
  stored response, so later passes no longer walk it. A refresh then derives the
  window from the use of the token: a retry inside it is refused and the session
  stays, and a replay after it still revokes the session.
- `EfActionLimiter.PurgeAsync` and `EfOneTimeIntentStore.PurgeAsync` delete in
  batches of 500; a cancellation keeps the batches already deleted. The session,
  access context and access source prunes send no statement for an empty batch.
- `PasswordCredentialService.HasPasswordAsync` no longer decrypts the hash with
  the EF store, so a stored hash that cannot be decrypted counts as a password
  there instead of failing. Unlinking a login provider still reads it.
- A write of a tenant's access policy applies at once on the node that took it,
  instead of after up to 30 seconds. Other nodes still follow within 30 seconds,
  and a failing zone source still keeps the last good snapshot.
- `AuditSealerOptions.CheckpointScanInterval` (5 minutes by default): the hosted
  audit sealers scan the registered sealing targets for idle chains due a
  checkpoint once per interval instead of on every poll, so the checkpoint of a
  quiet chain can arrive up to that much later. A scan takes `ChainsPerPass`
  chains per poll and goes on at the next poll while a full page signed or
  refused a chain; the scan of a tenant database, which took one page per
  interval, does the same. A scan that fails runs again after `PollInterval`, a
  delay that doubles up to `CheckpointScanInterval`, and a sealing target that
  fails no longer stops the other targets of the same pass.
- The audit save interceptor detects changes once and asks the database guard,
  the context match and the capture policy once per partition in a save. The
  sealer reads the head and the last checkpoint of a chain again only when one
  is due.
- The security alert dispatcher polls less often while it has nothing to
  deliver: the wait starts at 1 second and doubles up to 15 seconds, or ends at
  the next retry or lease expiry when that comes sooner. An alert committed by
  the same node wakes it at once; one committed by another node waits at most 15
  seconds.
- Webhooks: a claim stops reading scopes once enough of them have rows, and the
  scopes left out come first in a later pass; a delivery loads its subscription
  and message in one read, and a failed attempt sets the pause in the same
  statement as its counters; a fan-out pass reads the subscriptions of its
  messages once and marks a message with no delivery to add without a
  transaction. Maintenance also ends the pending deliveries of a subscription
  that no longer exists. A subscription created while a pass runs can miss a
  message of that pass; a `RecoverAsync` call can add it.
- The notification mail fan-out writes each batch of up to 50 recipients to the
  EF mail outbox in one transaction, with one read of the deduplication markers.
  When a batch fails for any reason but cancellation, its recipients are
  enqueued one by one, and the markers settle a batch that did commit. With your
  own `IMailOutbox` or `IMailOutboxWriter`, each recipient is still enqueued and
  marked before the next.
- The hosted mail outbox dispatchers look for expired leases and expired
  submissions every 30 seconds per database instead of on every poll, so a
  recovery can start up to 30 seconds later than the next poll. While a backlog
  of expired rows is left they look again with every batch, and expired leases
  are claimed before pending items. A failed look is retried at the next poll,
  then every 30 seconds while it keeps failing. `DispatchOnceAsync` always
  looks.
- Notifications send fewer commands: a mandatory type reads no preferences or
  digest settings, a list page and a mark read take the read flag from the same
  query as the page, and due digests are claimed from one candidate read per
  batch of 20. The retention skips the child deletes when no notification has
  expired, and purges the read rows covered by a read-all watermark once a day
  per database and node instead of at every maintenance.
- `NotificationCatalogCache` holds at most 1,024 entries and drops idle ones
  first. A dropped entry has no last good snapshot to serve if its source then
  fails.
- The API key snapshot loads only unrevoked keys of enabled consumers, and a
  first presence join reads the rows of its session once. `IN` lists of up to
  256 values are padded to a power of two in the inbox and mail outbox queries,
  so one query shape serves any count.
- EF no longer adds its savepoints inside the transactions that the audit,
  access chain, account, session, detection, webhook, mail outbox and
  notification stores open. They stay where host code gets the context: your own
  `IMailOutboxWriter`, an `IMailOutboxObserver` call and a password write with
  an `IPasswordWriteParticipant`. A host context that turned
  `AutoSavepointsEnabled` off keeps it off.
- `ChangeFeedPage<T>.FromWindow` has an overload with `reachedCursor` and
  `stoppedBeforeHead`, for a read that stops before the feed head, such as one
  that bounds the rows it scans: a short or empty page then continues at the
  reached position with `HasMore` true. A stopped page that does not move the
  cursor throws. The existing overload is unchanged.
- `WebhookStoreOptions.Dispatch` (default true) turns the webhook dispatcher off
  in a process that only publishes and manages webhooks. With false, publishing,
  `IWebhookSubscriptions` and the subject erasure work as before, and the
  process claims, sends and maintains nothing, runs no polling query and builds
  no HTTP client. Another process over the same databases must dispatch; it
  finds the rows at its next poll, within its `IdleInterval`. The value is read
  once, when the webhook services are first resolved.
- Webhooks: `IWebhookSecretResealer.ResealAsync(scope)` seals the stored signing
  secrets of a scope again with the current protector, so a host can retire a
  protector key without rotating the secrets its receivers hold. It returns how
  many secrets were resealed and how many did not open, can be repeated, and
  writes a `webhooks.secrets-resealed` audit entry per changed subscription.
  Payloads and response excerpts are not resealed: keep the old key for
  `Retention` plus `MaximumAge`, as the outbound webhooks guide describes, and
  for as long as audit values, provider grants or queued mail sealed with it are
  needed.
- A webhook delivery whose node cannot reach the key store of Data Protection
  waits for its lease and is tried again, as documented. It ended as
  `Unreadable` for good before, because Data Protection reports that failure
  with the exception type of a damaged value.
- `ApiKeyAuthenticationOptions.EvaluateAdmissionAsync`, null by default, is an
  admission hook that returns an `ApiKeyAdmission`: `Admitted`, `Refused` or
  `Unavailable(retryAfter)`. When the check is unavailable, throws or times out,
  the request is not authenticated and its challenge answers 503 with
  `Retry-After` and `Authentication.ApiKeyCheckUnavailable` instead of 401, also
  on `WithTasselliDenials()` endpoints, so a client retries instead of taking
  its key as revoked. An unknown key keeps its 401 and never reaches the hook.
  `AdmitAsync` is unchanged; setting both fails options validation. On an MCP
  endpoint the refusal metric still counts such a request as `unauthenticated`.
- Schema change: `notification_reads` gains an index on `NotificationId`, which
  the purge of expired notifications needs, and `audit_entries` loses three
  indexes that no Tasselli query used: (EntityType, EntityKey,
  RecordedUtcTicks), (PerformedByKey, RecordedUtcTicks) and TransactionId.
  Generate your migration; on large tables create the index online or
  concurrently. If your own queries use one of the three, add it to your model
  before you generate the migration, as the audit trail guide shows.
- Stored mail templates take their sources from the registered `ICacheService`,
  such as the one of `AddTasselliCache`, by default. Entries are keyed by
  revision and every render still asks the database for the current one, so an
  edit through the store applies at once on every instance. If you edit the
  sources with your own SQL, set the new `Revision` too, or a cached copy of the
  old text is sent until it expires. A host without an `ICacheService` sees no
  change. `AddTasselliMailTemplateStore` has an overload with
  `MailTemplateStoreOptions`: `Cache` turns it off, `CacheDuration` (1 hour)
  bounds it.
- `AddTasselliSessionPruning` prunes expired sessions, tokens and challenges in
  the background, every 15 minutes by default. It is opt-in: a host that does
  not call it keeps scheduling `PruneSessionsAsync`.
- `PruneSessionsAsync` finds the sessions whose idle window ended through their
  expired tokens instead of scanning the sessions table. It needs no new index.
- Upgrade note: an idle `AuditSealer` slows from one pass per second to one
  every 5 seconds, so a new audit entry can stay unsealed for up to 5 seconds.
  Set the new `AuditSealerOptions.IdleInterval` to `PollInterval` to keep the
  previous pace; a value below `PollInterval` fails at startup. The registered
  sealing targets of `AuditTenantSealer` slow down to 5 seconds too, or to its
  `IdleInterval` when that is shorter. While idle, either sealer looks for due
  checkpoints of its targets at most once per wait, also when
  `CheckpointScanInterval` is shorter.
- Webhook signing and receiver verification no longer copy the body. The
  signing keys decoded for a delivery, an imported secret or a refused receiver
  configuration are cleared after use. The receiver reads a body into a buffer
  that grows only as bytes arrive, never from the declared length alone.
- Publishing a webhook writes its payload once instead of three times, and a
  fan-out matches the type list of a subscription without splitting it. The
  payload bytes and the data limit are unchanged.
- Audit checkpoints, verification and sealing use much less memory on large
  entries. The hashes are unchanged.
- Microsoft Graph mail is encoded in one buffer, and a large draft no longer
  writes the message once per file. Template model limits, inline images, idle
  signal flushes, presence checks and session sweeps allocate less.
- The session, account, password and refresh token reads of the EF stores are
  compiled once per EF model. On SQLite an authenticated request allocates about
  47 KB less in its session authentication. `ReadAsync` of the account store
  throws `Authentication.InvalidInput` for an invalid subject directly, not
  inside the `InvalidOperationException` of EF.
- JSON bodies of the session and identity routes are read into a buffer sized
  from the declared length and cleared after use; the size cap still counts the
  bytes read. `Argon2idPasswordHasher.Hash` clears the password bytes it
  encoded.
- MCP size limits count characters without building strings, and a tool search
  reuses the search text and the descriptor length of each tool. Limits and
  authorization are unchanged.
- Token, subject and API key hashing use stack buffers that are cleared, and the
  fixed session cookie purposes keep their Data Protection protector, so an
  `IDataProtectionProvider` of your own is asked for them once per process, not
  on every call. Stored hashes and cookies stay valid.
- `FusionCacheService` reuses the entry options of its last duration, so a
  change made to `DefaultEntryOptions` after the first call may not apply to a
  duration already in use.
- Webhooks: a host can decide again right before each attempt with an
  `IWebhookDeliveryGate`, a singleton it registers. `Send` lets the attempt
  leave, `Skip` ends the delivery with the new end reason `Refused`, and
  `Disable` also disables the subscription with the new reason `Host`. A gate
  that throws, takes more than 5 seconds or answers an undefined value sends
  nothing, and the delivery is asked about again after its lease, until
  `MaximumAge`. `WebhookOptions.DisableOnStatus`, null by default, names the
  answers that disable a subscription at once, with the new reason `Rejected`,
  or `Gone` for a 410. Both tell `IWebhookSubscriptionObserver`, append
  `webhooks.subscription-auto-disabled` and count in the webhook metrics, with a
  new `tasselli.webhooks.gate{decision}`. A host that uses neither sees no
  change from them, and they add no schema change of their own (the
  `VerifiedUtcTicks` migration below still applies); code that switches over
  `WebhookDisableReason` or `WebhookDeliveryEndReason` needs the new values,
  which clients of the routes see as `host`, `rejected` and `refused` (RFC
  0015).
- Webhooks: `CollapsePending()` on a declared type is for signals that only say
  that something changed. When the first attempt of a delivery gets a 2xx, up to
  1,000 deliveries of the type that already waited for the same subscription end
  without a request, `Delivered` with the new end reason `Collapsed`. Their
  payloads are never sent. It bounds requests, not rows: every message still
  writes its deliveries. Use it only when each consumer has one subscription for
  the type or deduplicates per subscription, since a `webhook-id` is the same
  for every subscription; otherwise a signal can be lost. A type without the
  flag runs the same queries as before, and the flag adds no schema change of
  its own. Clients of the routes see `collapsed`, on deliveries that are
  `delivered` (RFC 0015).
- Webhooks: `WebhookOptions.VerifyEndpoints`, off by default, sends events only
  to an endpoint that echoed a signed challenge. New subscriptions, and enabled
  ones whose URL changes, are then `Unverified`, a new state, and receive
  nothing but the challenge that `IWebhookVerification.SendChallengeAsync` or
  the new `POST {prefix}/subscriptions/{id}/verify` route sends. Subscriptions
  that are already enabled stay enabled. A test before the proof answers the new
  `Webhooks.NotVerified`, and a 2xx without the echo ends the challenge with the
  new end reason `Unconfirmed`. Migration: every host that maps the webhook
  tables, also with the option off, generates one for the nullable column
  `webhook_subscriptions.VerifiedUtcTicks`, and applies it before the new
  version starts. Code that switches over `WebhookSubscriptionState` or
  `WebhookDeliveryEndReason` needs the new values. With the option on, clients
  of the routes see the state `unverified`, the reason `unconfirmed` and
  `verifiedAt`; update a page that shows subscriptions before you turn it on
  (RFC 0015).
- `MapTasselliWebhooks` now reads `WebhookOptions` while it maps, so invalid
  options throw there instead of at start (RFC 0015).
- Fix the access context observers over a pooled context factory: in a host with
  `AddPooledDbContextFactory` and an `IAccessContextObserver`, the event of a
  save that failed or was retried stayed on the pooled context, and an observer
  could receive it with a later request, with the account key and the client
  data of the first one. An event now reaches no observer after the lease of the
  context that wrote it. Hosts with a context factory without a pool, or without an
  observer, were not affected.
- Fix the capture switches over a pooled context factory: a switch written with
  `IAuditCaptureSwitch` in a transaction that never committed stayed pending on
  the pooled context, so a later save could record a type whose capture is off.
  No entry was lost.
- The symbols of the packages carry normalised source paths, so a debugger finds
  the sources through SourceLink.
- Documentation: a guide to run Tasselli in production, with runtime settings,
  container memory, unsupported modes, connection limits, pooled contexts,
  command timeouts and retries.
- The packages `Tasselli.Authentication.AspNetCore`,
  `Tasselli.Detection.AspNetCore`, `Tasselli.Notifications.AspNetCore`,
  `Tasselli.Presence.AspNetCore`, `Tasselli.Search.AspNetCore` and
  `Tasselli.Webhooks.AspNetCore` contain route code generated at build time
  instead of at start. In a test host with 140 endpoints the start went down
  from 236 to 207 ms and the first response from 74 to 31 ms. Routes, responses
  and the OpenAPI document are the same, and a host needs no new setting.
- Upgrade note: a host that maps routes of those six packages and sets
  `TypeInfoResolver = null` in its HTTP JSON options no longer starts. Leave the
  default, or set a `DefaultJsonTypeInfoResolver` or a source-generated
  `JsonSerializerContext`.
- Upgrade note: a missing service of a route of those six packages now always
  stops the host at start, with an error that names the service or the
  registration to add. Before, a host started without some of them, for example
  `CredentialService`, `LoginFlowService`, `PasswordCredentialService`,
  `PasswordResetService`, `EmailLinkLoginService`, `ISecurityDrill`,
  `DrillLoopback` or, for the client credentials route, `TimeProvider`, and the
  routes that need them failed when called. The `Add` methods of Tasselli
  register all of them.
- `Argon2idPasswordHasher` computes Argon2id with libsodium instead of a managed
  library. A password check takes less CPU and almost no managed memory.
  Parameters and the hashes it writes do not change, and a rollback needs
  nothing (RFC 0016).
- Breaking: `Argon2idPasswordHasher` runs only on Linux (glibc or musl; x64,
  arm64, arm), macOS (x64, arm64) and Windows (x64, x86, arm64). On any other
  platform register your own `IPasswordHasher` instead of
  `Argon2idPasswordHasher` (RFC 0016).
- Breaking: `Argon2idPasswordHasher.Verify` answers `Failed` for every value
  `IsSupportedHash` refuses. It accepts argon2id and argon2i at version 19, m
  from 4096 to 77824 KiB, t and p from 1 to 4, a salt of at least 8 bytes, a
  hash of 16 to 64 bytes and at most 512 characters. Hashes such as m=1024,
  m=80000 or t=5 verified before when a host called `Verify` itself. If you do,
  run `IsSupportedHash` over your stored values before upgrading, and reset or
  verify the refused ones by other means (RFC 0016).
- Breaking: `IsSupportedHash` refuses an Argon2 string with a `data=` parameter,
  which the version before accepts, and one with non-ASCII characters. If you
  keep hashes in your own table, look for `,data=` in it before upgrading. The
  rows of Tasselli are encrypted and cannot be searched: after the upgrade the
  counter `tasselli.password_login.unsupported_hashes` counts the password
  checks of accounts with such a hash, which need a password reset (RFC 0016).
- Behavior change: `MaximumConcurrentVerifications` defaults to the smaller of
  the processor count and what fits in an eighth of the memory .NET reports, at
  19 MiB per check or the memory of `DummyHash` when that is larger. A small
  container with many processors runs fewer checks at a time. A value you set is
  kept, with a warning at start when it does not fit (RFC 0016).
- Upgrade note: password checks use native memory, which the .NET heap limit
  does not count. Leave `MaximumConcurrentVerifications` times 19 MiB of the
  container outside the heap, or 76 MiB each while imported hashes at the memory
  ceiling remain (RFC 0016).
- Upgrade note: on Windows, install the Microsoft Visual C++ Redistributable, or
  the hasher cannot load libsodium (RFC 0016).
- Upgrade note: a single-file publish leaves libsodium beside the executable.
  Ship both, or set `IncludeNativeLibrariesForSelfExtract` (RFC 0016).
- Upgrade note: a host that also uses NSec 25.4 gets the restore warning NU1608,
  an error where warnings are errors, because NSec 25.4 allows only libsodium
  1.0.20.x. Move to NSec 26.4 or later (RFC 0016).
- Upgrade note: a host that uses `Argon2idPasswordHasher` without
  `AddTasselliPasswords` learns that libsodium is missing at the first login,
  not at start. Call `Hash` once at start to find out earlier (RFC 0016).
- Breaking: `IMailboxReader.ListFoldersAsync`, `MailboxReadRequest` and
  `MailboxReadCursor` take the database index of the connection after its id,
  because a connection id is unique only within its database. Pass null on a
  host without tenant databases. Tasselli ships no reader, so only a host with
  its own implementation has to change.
- Stable releases are published to nuget.org only. GitHub Packages, which also
  received every stable version until 0.37.0, gets prereleases only. A project
  that restores stable packages from GitHub Packages must map `Tasselli.*` to
  nuget.org.

## 0.37.0 (2026-12-21)

- Search and usage memory (RFC 0007), both opt-in. `AddTasselliSearch`
  fans one query out in parallel to the providers the product registers with
  `AddTasselliSearchProvider`, asks only the providers the person may use in
  the current `WorkScope` (permission ids from the `PermissionCatalog`,
  optionally narrowed per request by `ISearchProviderAvailability`), cuts each
  provider at its own timeout and the request at `Deadline`, counted from the
  start of the request, and merges the hits into one ranked list with
  `incomplete` and `truncated`. When no time is left at the fan-out, every
  enabled provider is listed in `incomplete` and none is called. Each provider
  runs in a DI scope of its own, initialized by `ISearchProviderScopeInitializer`.
  Interpreters registered with `AddTasselliSearchInterpreter` turn patterns in
  the query into typed filters (`SearchIdentifierFilter`,
  `SearchAmountFilter`, `SearchDateRangeFilter`) before the fan-out. A
  per-provider bulkhead and breaker bound calls that ignore their token. Hits
  are validated (declared type, surrogate id, relative link, score) and the
  query, the filters and the titles never reach a span, a log or a metric.
  `SearchOptions` follow a configuration reload through a validated snapshot.
  `SearchPatterns` and `SearchText` help providers match text on any database.
  `IWorkScopeSource` and `WorkScope` (`Tasselli.Application.Scoping`) are the
  one scope port that search and usage share.
- `MapTasselliSearch` in the new `Tasselli.Search.AspNetCore` package
  (RFC 0007): `POST {prefix}` with `{ query, limit? }`, a body cap derived from
  `MaximumQueryLength`, `no-store`, and `Search.InvalidInput` (400),
  `Search.Forbidden` (403) and `Search.Unavailable` (503, the new
  `SearchUnavailableError`). The rate limit policy is required and must be
  partitioned per session or subject.
- The search and usage routes answer 403 (`Search.Forbidden`,
  `Usage.Forbidden`) to a restricted session even under a host group with
  `AllowRestrictedSession()`, and `UsageCallers.From` and `SearchCallers.From`
  return null for one (RFC 0007).
- `SearchKeys.IsText` also refuses U+061C, U+200E and U+200F, so a search hit
  or a usage item whose title or subtitle holds one is dropped, as one with
  another bidirectional control already was (RFC 0007).
- Usage memory (RFC 0007): `AddTasselliUsage`, `AddTasselliUsageStore<TContext>`
  (or `AddTasselliUsageMemoryStore` for one instance, with no erasure
  participant) and `IUsageItemResolver` keep one aggregate row per person,
  scope and item with a frecency score, no titles and no event log. Every read
  rechecks every item through the resolver and fails closed, and a resolution
  with a null forget list fails closed too. Rows expire after 90 days, the
  person can forget them or opt out, and impersonation sessions write nothing
  and read nothing; `GET {prefix}/settings` answers 409
  `Impersonation.ActorRefused` in an impersonation session, as a settings
  change does. `UsageEntryConfiguration` and `UsageOptOutConfiguration` map
  `usage_entries` and `usage_opt_outs`; the entries are keyed on `ItemKey`,
  the lowercase hex SHA-256 of the item id, so ids that differ only in case
  stay apart on every database, and the cap trim never goes below the cap
  under concurrent writes. The host generates its own migration.
  `AddTasselliUsageStore<TContext>` also registers the usage stage of the
  subject erasure, which deletes the person's rows at the `Product` stage and
  asks for a rerun after `ErasureRerunAfter` (2 minutes);
  `AddTasselliUsageErasure<TContext>` stays and changes nothing when called
  too. `IUsageStore.RemoveTenantAsync` walks the tenant's subjects with a
  cursor and `RemoveItemAsync` deletes one item from every memory of a tenant,
  for tenant removal and the erasure of a third party's record.
  `MapTasselliUsage` serves `events`, `frequent`, `recent`,
  `forget` and `settings`; `UsageCallers.From` builds the caller with the
  impersonation flag. New `UsageUnavailableError` (503).
- New meters `Tasselli.Search` and `Tasselli.Usage` and activity source
  `Tasselli.Search`, added to the Tasselli telemetry names;
  `tasselli.usage.refusals` counts each refusal once with the reason
  `invalid`, `forbidden`, `impersonated` or `unavailable` (RFC 0007).
- Documentation: the search and usage memory guide, and its rows in the subject
  erasure and observability guides (RFC 0007).
- Outbound webhooks (RFC 0013), off by default: `AddTasselliWebhooks`,
  `AddTasselliWebhookStore<TContext>` and `MapTasselliWebhooks` in the new
  packages `Tasselli.Webhooks`, `Tasselli.Webhooks.EntityFrameworkCore` (which
  depends on `Tasselli.Auditing.EntityFrameworkCore`) and
  `Tasselli.Webhooks.AspNetCore`. A host declares event types and publishes
  inside its own transaction (`IWebhookWriter`, `IWebhookPublisher`); the
  dispatcher fans each message out to the scope's subscriptions and delivers
  it through the guarded client, signed in the Standard Webhooks layout and
  without trace context headers, with every non-2xx retried up to 72 hours
  with equal-jitter backoff, a stored pause per subscription, in-flight caps
  per scope and subscription and round-robin across scopes. A pass claims
  only what the free sending slots of its database allow (`Parallelism`) and
  does not wait for the sends it starts, so a tenant's slow endpoint holds
  only its own slots and never the next claim; a freed slot goes first to the
  scopes with the fewest deliveries in flight. A node sends at most
  `DatabaseParallelism` times `Parallelism` deliveries at once across its
  databases, and a database refused for that bound is woken when a slot
  frees; a database whose sends end is passed again once half of
  `Parallelism` is free, so the freed slots are claimed together. `BatchSize`
  caps the scopes a claim reads and the rows it takes; the free slots usually
  take fewer. The sender keeps up to 256 connections per host (the guarded
  default is 4), so tenants whose endpoints share a host do not queue behind
  each other within the timeout. One row
  that fails never stalls the others. A delivery whose payload, or every live
  secret, cannot be opened ends `Failed` with the reason `Unreadable`.
  `modelBuilder.ApplyTasselliWebhooks(schema?)` maps the six tables
  `webhook_subscriptions`, `webhook_secrets`, `webhook_messages`,
  `webhook_message_subjects`, `webhook_deliveries` and `webhook_attempts`;
  messages are unique on `SourceKeyHash`, the lowercase hex SHA-256 of the
  source key, so keys that differ only in case stay apart on every database.
  Apply it and generate your migration, Tasselli ships none. A host that does
  not register it sees no change.
- Webhook management (RFC 0013): `IWebhookSubscriptions` creates, changes,
  enables, disables and deletes subscriptions, shows each signing secret once
  and stores it sealed, rotates and expires secrets, queues a test message,
  pages the delivery log, redelivers, and recovers failed or missing
  deliveries since a date. A URL change ends what was addressed to the old
  URL and clears the pause, the failure count and the 410 streak; recovery
  across the change is a separate operation. Recovery commits in batches of
  500 messages, each with its own audit entry, up to 10,000 messages per call;
  a call that stops half way keeps the committed batches and the next call
  goes on from there. `WebhookSubscriptionRequest` and `WebhookDestination`
  print a redacted `ToString`, since their URL can carry a tenant's token.
- Webhook management limits (RFC 0013): a test message waits out the
  subscription's pause like any delivery and is refused with
  `Webhooks.TestPending` while another one waits or less than a minute after
  the last one; concurrent test requests are serialized on the subscription
  row. A create counts and inserts in one serializable transaction, so
  concurrent creates never pass `MaximumSubscriptionsPerScope`; a create
  that keeps losing to concurrent ones answers `Webhooks.Conflict`.
  Redelivery is refused with `Webhooks.NotRedeliverable` when the
  subscription no longer selects the message's type or the scope can no
  longer see it. A subscription description refuses format characters (Cf),
  such as bidirectional overrides and isolates, with `Webhooks.Invalid`;
  this includes U+200D, so emoji joined with a zero-width joiner are
  refused in a description too (the Kit BFF already refuses them).
- `MapTasselliWebhooks` (RFC 0013) maps the tenant routes with the host's
  authorization policy and `IWebhookAccess`; the `Changes` group holds the
  routes that can send data to a new place, for the host's confirmation. A
  malformed body, cursor, filter or overlap answers `Webhooks.Invalid` (400).
  A body with a repeated property is malformed too. Audit entries, the
  detection signals `tasselli.webhook.address-refused` and
  `tasselli.webhook.url-refused`, whose detail names the subscription id when
  there is one, and a `Tasselli.Webhooks` meter, added to the Tasselli
  telemetry names, are included.
- RFC 0001 confirmation on the webhook changes (RFC 0013): `WebhookRoutes`
  also exposes `Create`, `Update`, `RotateSecret` and `RecoverAcrossUrlChange`,
  so each takes its own action name; one name on the `Changes` group is
  refused by the unique-name guard. Those handlers take `WebhookWriteInput`
  first, which `Describe` binds (scope and body as sent) and whose
  `ResolveAsync` repeats the routes' scope and access checks, and they spend
  the ticket after their own checks and before the effect. They spend it
  through the new `ITasselliActionTicketFeature` in `Tasselli.Kernel.AspNetCore`,
  which the confirmation filter sets, so the webhook package does not reference
  the authentication packages. A refusal of the service after the consume
  still spends the ticket: the client starts a new confirmation and never
  resends it. A route without an action is unchanged;
  `RequireTasselliAssurance` on `Changes` stays the group-wide alternative.
- Subject erasure (RFC 0013) deletes the messages that name the subject in
  `SubjectKeys`, with their deliveries and attempts, in every database of the
  router (participant `tasselli.webhooks`), and redacts subscription authors.
- Documentation: the outbound webhooks guide, and its rows in the subject
  erasure, observability and intrusion detection guides (RFC 0013).
- Documentation: the outbound webhooks guide says that the response excerpt
  is a read channel into the destination, visible to everyone who manages
  the scope; the guarded HTTP and outbound webhooks guides say that
  `AllowPrivate` can open a cloud metadata address and recommend denying
  `fd00:ec2::254/128` and `100.100.100.200/32` in `DeniedNetworks`.
- `GuardedHttpOptions.DeniedNetworks` (CIDR networks, `System.Net.IPNetwork`)
  and `GuardedHttpOptions.DenyAddress` refuse further addresses on top of the
  address rule, such as the host's own public egress address. They are checked
  where the rule is, on an IP literal host and on every resolved address at
  connect, so a second resolution cannot get past them, and a denied address
  is refused as a non-public one (`Url` or `NonPublicAddress`). IPv4-mapped
  addresses are read as IPv4, a callback that throws refuses, and denials never
  admit an address the rule refuses. `Create` refuses a default list, a
  default entry or `0.0.0.0/0`, which equals one, and an IPv4-mapped prefix. `WebhookOptions` has the same two options, applied at the
  URL check on create and change and at every delivery. Hosts that set neither
  see no change.
- `ObservabilityOptions.RedactOutboundHttpDestinations`, off by default,
  removes the destination from outbound HttpClient telemetry: `server.address`,
  `server.port`, `network.peer.address` and `network.peer.port` on
  `System.Net.Http` client spans, the message and stack trace of the exception
  event of a failed request (it keeps `exception.type`), every
  `System.Net.Http` metric tag outside a fixed allowlist, and the
  `System.Net.NameResolution` metrics. `KeepOutboundHttpMetricTags` adds keys
  to that allowlist, such as tags added with HttpClient metrics enrichment, and
  registration refuses a destination key in it. Recommended for hosts that call tenant-
  or customer-chosen URLs, such as outbound webhooks; see the observability
  guide.
- Breaking: the metrics whose Tasselli views drop tags (`System.Net.Http` and
  `System.Net.NameResolution` with `RedactOutboundHttpDestinations`, the
  database driver meters and the MCP SDK meter) are exported, while OTLP
  metrics export is on, from a second meter provider with exemplars off,
  because an exemplar carries the tags a view drops, such as `server.address`,
  as filtered attributes. It has the Tasselli views and the export interval and
  reads the OTLP endpoint, protocol, headers and resource attributes from the
  environment or the configuration. The host's views, exporter options set in
  code or DI (`ConfigureOtlpExporter`, `services.Configure<OtlpExporterOptions>`)
  and resource detectors reach only the main provider, so OTLP authentication
  headers set in DI are not sent with its exports. It is flushed and disposed
  when the host disposes the main provider; `ForceFlush` on the main provider
  does not reach it. Meanwhile the main provider drops those meters: a reader
  or exporter a host adds there no longer receives them, and a host's own
  subscription to them there is not exported a second time. With OTLP metrics
  export off there is no second provider, Tasselli does not subscribe those
  meters, and a host's own subscription is filtered by the views. Every other
  metric follows `OTEL_METRICS_EXEMPLAR_FILTER` or the host's own
  `SetExemplarFilter`, as before. The observability guide lists a host's own
  subscription to one of those meters with the export off, a bucket-only view
  on a `System.Net.Http` instrument, `KeepOutboundHttpMetricTags` keys that
  carry the host under another name, and `DiagnosticListener` subscribers among
  the cases where the redaction fails open.
- Inbound webhook verification (RFC 0014), off by default. `WebhookScheme`
  holds `Standard`, verified through `StandardWebhookSigner.Verify`, and
  `Hmac`, a provider's own format set on `HmacWebhookScheme`: the `Separate` or
  `Combined` (`t=...,v1=...`) layout, hex or base64, HMAC-SHA256 or
  HMAC-SHA512 (SHA-1 is not offered) and the signed content `Body`,
  `TimestampDotBody` or `IdDotTimestampDotBody`. The MAC of each key is
  compared in constant time with every candidate before the timestamp is
  judged; timestamps are plain digits, and `Combined` reads at most 16 pairs.
  `WebhookReceiverKeys` carries the keys and the receipt partition of one
  request and writes no key in `ToString()`. `WebhookReceiverOptions` in
  `Tasselli.Webhooks.AspNetCore` (`Secrets` or `SecretsAsync`, `Tolerance`,
  `ReplayWindow`, `ProcessingLease`, `MaximumBodyBytes`) is validated at start,
  which refuses a timestamp or an id the format does not sign. Documentation:
  the receiving webhooks guide (RFC 0014).
- `AddTasselliWebhookReceiver(name, configure)` and
  `RequireWebhookSignature(name)` verify an endpoint's requests
  before it binds its parameters: 413 on a declared length over
  `MaximumBodyBytes` and on a body read past it, then one answer, 401
  `Webhooks.InvalidSignature` with no detail, for unknown keys and every
  signature failure. Model binding reads the verified bytes. Each message runs
  once per receiver, partition and id (the SHA-256 of the body for a scheme
  without an id): a processed duplicate answers 200 without the handler, a live
  lease 409 `Webhooks.InProgress` with `Retry-After: 5`, and a store failure
  503 without the handler. A 2xx marks the receipt processed for
  `ReplayWindow`; an exception or another status deletes it, and both are
  conditioned on the lease token. The handler finds the message in
  `IWebhookReceiptFeature`. Without the declared receiver or a receipt store,
  the endpoints fail when they are first built, usually at the first request
  (RFC 0014).
- Receipt stores: `AddTasselliWebhookReceipts<TContext>()` on the
  host's `IDbContextFactory<TContext>`, without the tenant router, with an
  hourly purge in pages of 1,000, and `AddTasselliWebhookMemoryReceipts()` for
  Development only. `modelBuilder.ApplyTasselliWebhookReceipts(schema?)` maps
  `webhook_receipts`, keyed by the lowercase hex SHA-256 of receiver, partition
  and id, so ids that differ only in case stay apart on every database;
  `ApplyTasselliWebhooks` does not map it. Apply it and generate your
  migration, Tasselli ships none. `IWebhookReceiptStore`, `WebhookReceiptKey`
  and `WebhookReceiptClaim` let a host bring its own store (RFC 0014).
- Detection rules `tasselli.webhook.receiver.signature-invalid` and
  `tasselli.webhook.receiver.stale` (Low), and the counter
  `tasselli.webhooks.receiver.requests{outcome}` on the `Tasselli.Webhooks`
  meter, whose tags carry no partition, id or address (RFC 0014).
- Documentation: the replay, lease and store sections of the receiving
  webhooks guide, and its rows in the intrusion detection guide and the
  persistence rules (RFC 0014).
- The inbound webhook receiver reads the body, up to `MaximumBodyBytes`,
  before it calls `SecretsAsync`, so an oversized body answers 413 for a known
  and an unknown partition alike and the status no longer tells whether a
  partition exists. An unknown tenant now costs a body read up to the limit
  (RFC 0014).
- A partition outside its grammar returned by `SecretsAsync`, such as a raw
  route value with a trailing space, answers the same 401 as unknown keys and
  is counted `unknown-keys`, instead of a 500 with a logged exception on every
  request (RFC 0014).
- The `tasselli.webhook.receiver.stale` rule is tracked apart from the
  per-source keys of `signature-invalid`, so forged requests from many
  networks can no longer fill the 4,096-key map and silence it (RFC 0014).
- Start refuses a `ReplayWindow` under twice `Tolerance` plus 1 minute, and a
  static `Secrets` entry of an HMAC scheme under 24 UTF-8 bytes (RFC 0014).
- Documentation: a webhook partition is the canonical id the lookup returns,
  never the raw route value, with one key set per partition, and the handler
  checks the payload's tenant against `receipt.Partition`; host-side
  deduplication keys on the partition and the id together; receipts per
  partition are capped with a limiter in the handler (RFC 0014).
- Breaking: `AddTasselliObservability` also refuses an `OtlpEndpoint` and an
  `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_<SIGNAL>_ENDPOINT` value
  with user info, a query or a fragment, even an empty `?` or `#`, so a
  credential cannot ride in the endpoint and the signal path stays intact. Such
  a value now stops startup with the existing `ArgumentException`; send
  credentials with `OTEL_EXPORTER_OTLP_HEADERS` (#34).
- `GuardedHttpOptions.AllowSingleLabelNames`, off by default, accepts a
  single-label host name such as a container or staging service name. `Create`
  refuses it without `PrivateNetwork = AllowPrivate`; `localhost`, `local` and
  `internal` stay refused, and every resolved address still passes the address
  rule and the denials at connect. Webhooks do not expose it (#39).
- `ApiKeyAuthenticationOptions.AdmitAsync`, null by default, runs after a key
  matches (through the snapshot, `Validator` or `Keys`) with the request, the
  principal and the request's cancellation token, and can refuse the request,
  for products that recheck the client or the credential on every request.
  `false` or an exception fails as an unknown key does, with the same 401, and
  an exception logs only its type. Documentation: the API keys section of the
  request security guide (#35).
- `ConditionalRequests.CheckIfMatch` in `Tasselli.Kernel.AspNetCore` checks
  the `If-Match` header of a write against the current ETag of the resource
  (RFC 9110): `*` matches any existing resource, tags compare strongly so a
  weak tag never matches, a missing header answers 428 when required and no
  match 412. `SetEntityTag` writes the strong ETag. New
  `PreconditionRequiredError` (`Precondition.Required`, 428) and
  `PreconditionFailedError` (`Precondition.Failed`, 412) in the Tasselli error
  envelope. Endpoints that do not call it see no change (#30).
- Documentation: the conditional writes guide (#30).
- `ChangeFeedPage<T>` in `Tasselli.Kernel.Common.Pagination` for change
  feeds: `NextCursor` is always present, `HasMore` is true only when the window
  held the look-ahead row, and a short or empty page continues at the
  `headCursor` the caller passes, so an empty page still advances.
  `CursorPage<T>` is unchanged (#37).
- Documentation: the change feed section of the pagination guide, and its
  Italian copy (#37).
- Tenant network zones: a tenant id with a control character, a line or
  paragraph separator (U+2028, U+2029) or a format character (Cf, such as a
  bidirectional control, a zero-width space or a tag character) is now refused
  like any invalid id, so it can no longer forge or hide an entry in a text
  log. Writes refuse it with `Authentication.InvalidAccessRule`, and reads give
  no snapshot, so the tenant's zone points fail closed with 503.
- Action confirmation compares the typed phrase without the bidirectional
  embeddings, overrides and isolates (U+202A to U+202E, U+2066 to U+2069) on
  both sides, as the Kit shows it. A resolver phrase such as a display name
  with a right-to-left override was shown reordered and could not be typed;
  the letters and their order still have to match.
- Upgrade note: `Tasselli.Webhooks` uses internals of `Tasselli.Kernel`,
  `Tasselli.Webhooks.AspNetCore` uses internals of `Tasselli.Webhooks`, and
  `Tasselli.Webhooks.EntityFrameworkCore` and `Tasselli.Search.AspNetCore` use
  internals of `Tasselli.Application`. Keep them, `Tasselli.Webhooks.AspNetCore`
  and every other Tasselli package on the same version: a mixed set can fail
  at run time with a missing member.
- Upgrade note: before upgrading, while still on the earlier release, find
  the tenant ids with such characters in `authentication_network_zones` and
  `authentication_access_rules`, delete their zones and rules with
  `DeleteZoneAsync` and `DeleteRuleAsync` of the access policy store (or the
  routes that call them), which audits the change, and put them again under
  the tenant's real id. Once upgraded, the store methods that write or delete
  a tenant's zones and rules refuse the id, so those rows can no longer be
  changed or removed through Tasselli.
- Upgrade note: while OTLP metrics export is on, a reader you add to the main
  meter provider, such as Prometheus, no longer receives `System.Net.Http` and
  `System.Net.NameResolution` (with `RedactOutboundHttpDestinations`), the
  database driver meters or the MCP SDK meter, and your own subscription to them
  on the main provider is dropped, unless a view of yours also matches the
  instrument (such as histogram buckets for `http.client.request.duration`),
  which still makes its own stream there with every tag; remove that view or
  move the buckets out of it. Set the OTLP authentication headers in the
  environment or the configuration (`OTEL_EXPORTER_OTLP_HEADERS`), not in code
  or DI, so the exports of those meters carry them too.

## 0.36.0 (2026-12-19)

- Provider token retention and revocation (RFC 0009), off by default.
  `OidcProvider.TokenRetention` and `ExternalProviderDriver.TokenRetention`
  (`None`, `Revocation`, `ApiAccess`) hand a provider's refresh and access
  tokens to the registered `IProviderTokenSink`s after a completed login or
  link, never on reauthentication. Tasselli stores nothing unless the grant
  store below is registered, and the tokens never reach the ticket, a cookie, a log or a metric. `ProviderTokens` exposes them only through
  `RevealRefreshToken()` and `RevealAccessToken()`, so serializing it or destructuring
  it into a log writes no token. Each sink runs on a 10 second budget of its own, not
  on the request's cancellation, so a client that disconnects after the login does not
  lose the grant. A second, different `ProviderTokenSubject.Set` in one request throws
  and leaves the tokens with no subject; on the Tasselli identity path the conflict is
  logged and the login completes. A product completion
  names the local subject with `ProviderTokenSubject`. A Google provider with
  retention requests `access_type=offline`; `OidcProvider.ForceRefreshToken`
  adds `prompt=consent`. Start fails when a provider keeps tokens and no sink
  is registered.
- `IProviderTokenRevocation`, registered by `AddTasselliOidc` and
  `AddTasselliExternalProviders`, revokes a kept token and answers
  `Revoked`, `AlreadyInvalid`, `Unsupported`, `Rejected` or `Unavailable`.
  Apple and Google use pinned RFC 7009 endpoints, Microsoft answers
  `Unsupported`, runtime drivers use a revocation endpoint they list
  (`RevocationEndpoints`, `RevocationOrigins`, `RevocationAuthentication`,
  with the new `ExternalClientAuthentication.None`), and any provider can use
  a keyed `IProviderTokenRevocationAdapter`. Apple answers 200 even for a
  token sent with the wrong client id, so the stored client id must be the
  issuing one.
- Native Apple and Google sign-in: `OidcNativeTokenExchange.AuthorizationCode`
  and `OidcNativeClient.CodeRedemptionClientId` let Tasselli redeem the app's
  authorization code after the login completed, validate the returned ID
  token against the sign-in (same issuer and subject; nonce required for
  Apple, checked when present for Google) and hand its tokens to the sinks.
  A failed redemption never fails the login. The redemption has its own 10
  second budget and finishes when the app disconnects; only the pinned Apple and Google
  token endpoints are called. A Google code is redeemed with
  the web client id and its existing secret, without `redirect_uri`; with
  `Revocation` retention, a returning user's code without a refresh token
  counts `no-token`. Start refuses `CodeRedemptionClientId` for Microsoft,
  and for Google when it is not the provider's `ClientId`.
- `IOidcClientSecretSource.GetAsync(providerId, oauthClientId, ct)` and
  `OidcClientSecretOptions.ClientSecretsByClient` supply the secret of a
  client other than `OidcProvider.ClientId`, such as an Apple bundle id. The
  default member throws `NotSupportedException`.
- Detection rules `tasselli.provider-token.revocation-rejected` (Medium) and
  `tasselli.provider-token.subject-mismatch` (High); counters
  `tasselli.provider_tokens.captures` and `tasselli.provider_tokens.revocations`
  on the `Tasselli.Authentication` meter.
- Provider grant store (RFC 0009 phase two), a second opt-in:
  `AddTasselliProviderGrantStore<TContext>` keeps the refresh token (or an access
  token that does not expire) of each completed login and link in the new
  `provider_grants` table, one row per account and OAuth client id, encrypted
  with the host's `ISecretProtector` and bound to the local subject. Apply
  `ProviderGrantConfiguration` and generate your migration; Tasselli ships none.
  It is an `IProviderTokenSink` and registers the subject erasure participant
  `tasselli.provider-grants`, which revokes and deletes the subject's grants: a
  provider that rejects or cannot be reached leaves a `Partial` run with
  `RerunAfter` to run again with the same `ErasureId`, unless
  `DeleteUnrevokedOnErasure` deletes the row as abandoned. The unlink route
  queues the revocation, and a hosted pruner registered by `AddTasselliIdentity`
  retries it with backoff up to `MaximumUnlinkAttempts`, and revokes Login
  grants that stay unbound for `UnboundLifetime`. A Link completion must call
  `ProviderTokenSubject.Set`, or its tokens are not stored. New:
  `IProviderGrantStore`, `ProviderGrantStoreOptions`,
  `SecurityEvent.ProviderId` (set on `LoginProviderUnlinked`), the audit codes
  `Authentication.ProviderGrantStored`, `.ProviderGrantRevoked`,
  `.ProviderGrantRevocationFailed` and `.ProviderGrantAbandoned`, the signal
  `tasselli.provider-token.abandoned` (Medium) and the counters
  `tasselli.provider_grants.pending` and `tasselli.provider_grants.unbound_link`.
  `provider_grants` also holds one key row per authority, the HMAC key of the
  account lookup wrapped with `ISecretProtector`; do not delete it. While grant
  rows are left and the key row is missing or cannot be read, the store makes
  no new key and fails closed: a login stores nothing, the pruner touches no
  row and an erasure keeps every row with `RerunAfter`; restore the key row
  from a backup. `ProviderGrantRecord.Version` is a concurrency token moved by
  every login, replacement, binding and revocation queueing, so concurrent
  writes to one grant do not overwrite each other; `ReplaceAsync` reads a
  changed row again and throws `DbUpdateConcurrencyException` after five
  conflicts in a row.
  When Tasselli identity signs in with an external provider, start fails unless
  `UnboundLifetime` is at least five minutes longer than
  `TasselliIdentityOptions.OidcRegistrationLifetime`. A binding that passes a row to a
  subject writes `Authentication.ProviderGrantStored` for that subject.
  `DeleteUnrevokedOnErasure` does not delete the rows kept while the key row cannot be
  read. Errors for an unreadable key row are logged once an hour, those for unreadable
  rows once per provider and hour, and a login whose tokens cannot be stored for that
  reason logs a warning.
  A host that does not call it sees no change.
- Fresh factor for account changes (RFC 0010), off by default.
  `TasselliIdentityOptions.AccountChange` (`TasselliAccountChangeOptions`: `Mode`,
  `RemovalLevel`, `MaximumAge`, `RecentFactorCooldown`, `SignalAfter`), and
  `MfaPolicy.AccountChange` per subject or tenant. In `AccountChangeMode.FreshFactor`
  a password change, a factor enrollment, a factor removal and new recovery codes of a
  subject with a factor need an account change proof: a step-up begun with
  `purpose: "accountChange"` on `/step-up/totp`, `/step-up/passkey` or
  `/step-up/device-key`, sent in the step-up header and spent by that one change,
  within `MaximumAge` (5 minutes, never more than `StepUpMaximumAge`). The session, an
  elevation window and a remembered session never count, and an enrollment's begin
  records the proof for its completion. Under `AccountChangeRemovalLevel.MatchRemoved`,
  the default, removing a user-verified passkey asks a passkey proof. A refused change
  answers 401 `Authentication.AccountChangeProofRequired` (`AccountChangeProofRequiredError`,
  with `level` and `methods`). Every other consumer (`AcceptTasselliStepUp`,
  `RequireTasselliAssurance`, `/elevate`, action verification and the access step-up
  point) refuses an account change proof unspent with 400 `Authentication.InvalidProof`,
  and the account change routes refuse a proof without the purpose the same way.
  `POST /password` reads the step-up header only in this mode.
  `/reauthentication/password` and the external reauthentication completion routes
  take the same `purpose` and mint a Primary account change proof; for a subject in
  `Session` mode the member is 400 `Authentication.InvalidInput`, as before. A
  `PasswordChangeRequired` session may use the step-up routes for this purpose only:
  when `RepairKinds` admits that kind and `SetupKinds` is not empty, the session scheme
  lets it through to them for a `FreshFactor` subject only, and their filter answers
  every other use with the same 403 `Authentication.SessionRestricted` envelope, before
  the body or an access rule; for any other subject the scheme refuses it as before,
  and the kinds the routes declare do not change. `/state` gains `accountChange: {mode, removalLevel, maximumAgeSeconds}` in this
  mode. A `StrongAuthenticationService` the host resolves itself applies the mode
  whatever its authority: `AddTasselliIdentityPolicy` now registers
  `AuthenticationActorScope` with the account change rules, replacing an earlier
  registration; a host scope registered after `AddTasselliIdentity` drops the rules,
  and start fails then when the host options say `FreshFactor` and the authority is
  not `TasselliHttpAuthenticationAuthority`. A Recovery session that signed in before
  the current recovery codes were issued removes no factor (403
  `Authentication.SessionRestricted`), and removing the last factor clears the codes'
  provenance with them.
- Recent factor cooldown (RFC 0010): for `RecentFactorCooldown` (24 hours; 1 hour to 7
  days, or Zero to turn it off) a proof from a factor enrolled through a weaker proof
  cannot remove a stronger factor. A chain of enrollments keeps the first link's level
  and start, and new recovery codes carry the provenance of the proof that issued them;
  the removal answers 409 `Authentication.RecentFactorCooldown`
  (`RecentFactorCooldownError`, with `availableAt`). New: `EnrollmentAssurance` and
  `CooldownStartsAt` on `TotpCredential`, `PasskeyCredential` and `DeviceKeyCredential`;
  `AuthenticationAccount.RecoveryIssuedAt`, `RecoveryIssueAssurance` and
  `RecoveryCooldownStartsAt`; `AuthenticationCompletion.AccountChange` and `FactorId`;
  `AuthenticationChallenge.AccountChange`; `ChallengeStepUp.AccountChange` and
  `FactorId`. The redemption of an account change proof writes the audit code
  `Authentication.AccountChangeProofTotp`, `...Passkey`, `...DeviceKey`, `...Primary` or
  `...Recovery`; the signal `tasselli.account-change.refused` (Low, once per subject and
  hour) marks a change without any proof once `SignalAfter` is reached; the counter
  `tasselli.account_change.checks{operation,outcome}` is on the
  `Tasselli.Authentication` meter.
- Audit trail under forced row-level security (#19), off by default.
  `AuditSealerOptions.RequireSealerContextFactory` fails start when
  `AddTasselliAuditSealer` got no `sealerContextFactory`, or one that returns null,
  instead of sealing through the application factory with a warning. A new
  `AddTasselliAuditSealer` overload takes a `maintenanceContextFactory` for the orphan
  count and requeue of `AuditTrailMaintenance<TContext>`, hosted maintenance included;
  without it they run on the application factory as before, and under a tenant policy
  they undercount without an error. The audit guide gains a "Row-level security"
  section: the sealer, retention and maintenance principals must see every chain; a
  PostgreSQL script that forces row-level security on the six audit tables with an
  exact-match tenant policy on `ChainId` (and a retention class variant for company
  partitions only), the tenant set per transaction through `set_config(..., true)`;
  how `BeginPartition` and cross-partition scopes meet a `WITH CHECK` policy; open
  policies per role in place of `BYPASSRLS`; and an unverified SQL Server note.
  Tasselli's PostgreSQL tests run the script, then write, seal, requeue and retire
  under it. The existing overload keeps its signature, so nothing needs a
  recompile.
- `StandardWebhookSigner` and `WebhookVerification` in `Tasselli.Kernel`
  (namespace `Tasselli.Kernel.Webhooks`) sign and verify Standard Webhooks `v1`
  messages: `GenerateSecret` (32 bytes), `TryParseSecret` (24 to 64 bytes, the range of
  the specification), `Sign`, `SignatureHeader` for 1 to 3 keys, and `Verify`, which compares the MAC in constant time before it judges the
  timestamp, so `OutsideTolerance` marks an authenticated message. `Valid`,
  `MissingHeader`, `Malformed` (an id over 256 characters, a timestamp that is not
  plain digits, a header over 8 KiB or with more than 16 entries), `NoMatch` and
  `OutsideTolerance`; the tolerance is 1 second to 1 hour, in whole seconds, and an
  empty key throws `ArgumentException`. The detection webhook sink
  now signs with it, keeps its own rule (at least 32 bytes, no maximum) and sends the
  same bytes as before. A host that does not call it
  sees no change (RFC 0012).
- `GuardedHttpClientFactory.Create(GuardedHttpOptions)` in `Tasselli.Kernel` (namespace
  `Tasselli.Kernel.Net`) creates an `HttpClient` for URLs that tenants or customers
  choose. It refuses every address of the IANA special-purpose registries, multicast and
  the reserved range (`GuardedHttpClientFactory.IsPublicAddress`), for IP literals before
  the network and for every resolved address at connect, and connects to the address it
  checked; a name with any refused answer is refused. It never follows a redirect (a
  `3xx` is returned), never uses a proxy, accepts `https` on ports 443 and 8443 by
  default, tries at most `MaximumCandidates` addresses with a connect timeout each, and
  reads at most `MaximumResponseBytes` of a body (`Truncate` or `Fail`).
  `GuardedDestinations.AllowList` asks `AllowAsync` for every request, and
  `GuardedPrivateNetwork.AllowPrivate` opens the private-use, shared and unique-local
  blocks only. Every refusal throws `GuardedDestinationException` with one message;
  its `Reason` is for logs, never for a tenant. A synchronous `Send` throws
  `NotSupportedException`. A host that does not call it sees no change (RFC 0012).
- The OpenID Connect client (`ExternalHttpClientFactory`) connects through the guarded
  client's connect core, with the same exceptions, messages, DNS errors and timings, and
  `ExternalHttpClientFactory.IsPublicAddress` now applies
  `GuardedHttpClientFactory.IsPublicAddress`. A provider endpoint in 192.31.196.0/24,
  192.52.193.0/24, 192.88.99.0/24, 192.175.48.0/24, 2001::/23 (beyond 2001::/32, already
  refused) or 2620:4f:8000::/48 is now refused (RFC 0012).
- Fixed: `EfStrongAuthenticationStore.PruneSessionsAsync` also deletes expired
  strong-authentication challenges, consumed or not, up to `batchSize` per
  call, so `authentication_challenges` no longer grows without bound. Hosts that
  already schedule `PruneSessionsAsync` need no change; a context that does not
  map the challenges prunes sessions only. A host that uses strong
  authentication without interactive sessions never calls `PruneSessionsAsync`,
  so its challenge table still grows.
- Fixed: `ExternalHttpClientFactory.IsPublicAddress` also refuses the IETF protocol
  assignments `192.0.0.0/24` and the documentation ranges `192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32` and `3fff::/20`, so the OpenID Connect
  client no longer connects to them.
- Removed: `ConfirmationMode` and `RequireAuthConfirmationError`, obsolete since
  0.34.0; nothing in Tasselli issued or checked them, and `Error` no longer declares
  `RequireAuthConfirmationError` as a derived type. `ErrorType.RequireAuthConfirmation`
  stays and carries `ActionConfirmationRequiredError`. A host that still uses them no
  longer compiles: declare `RequireTasselliActionConfirmation` on the endpoint and move
  clients that retried with `X-Auth-Confirmation` and the `actionToken` and `mode`
  members to the action confirmation challenge.
- Removed: `IExternalAccountLinks`, obsolete since 0.26.0, and the
  `AuthenticationStateService` constructor that took it; the remaining constructor
  no longer has a `links` parameter. A host that still implements it no longer
  compiles: implement and register `ILoginProviderLinks`, whose
  `ListLinkedProvidersAsync` has the same shape. A host that registered only the old
  port gets an empty `reauthentication.providers` in `/state` until it does.
- Upgrade notes: nothing changes while `TokenRetention` is `None` and no grant store is
  registered; the
  fingerprint of a runtime provider stays as in 0.35.0 while the new
  revocation members are unset. Start fails when a fixed provider id equals an
  external login driver id and either keeps tokens or has a keyed revocation
  adapter. Turning retention on for an existing Google provider captures no
  refresh token for people who consented before, until they consent again.
  RFC 0010 changes no answer and no stored data in `Session` mode, the default, and
  host middleware sees the same requests as before. For a `FreshFactor` subject a
  `PasswordChangeRequired` session now reaches the step-up endpoints, so middleware
  after authorization sees those requests. Register a custom `AuthenticationActorScope`
  before `AddTasselliIdentity`, or Tasselli's, which carries the account change rules,
  is replaced. It needs no migration:
  the new members live in the protected payloads, and a credential, a recovery code
  set or a completion written without them has no provenance and counts as old. A
  custom `IStrongAuthenticationStore` that does not keep the whole account and
  challenge records must store the new members; a custom `IInteractiveSessionStore`
  that implements `ElevateSessionAsync` must skip a completion whose `AccountChange`
  is set. In `FreshFactor` mode every client that changes the password or factors
  must send an account change proof, so pair the mode with a Kit that does.

## 0.35.0 (2026-12-15)

- **Breaking:** `ObservabilityOptions.OtlpEndpoint` is now a base URI with the
  meaning of `OTEL_EXPORTER_OTLP_ENDPOINT`. Over `HttpProtobuf` Tasselli
  appends `v1/traces`, `v1/metrics` and `v1/logs`; over `Grpc` it uses the URI
  as given. Remove a signal path such as `/v1/traces` from the option, or each
  signal posts to a doubled path (RFC 0005).
- `AddTasselliObservability` reads the standard `OTEL_*` variables from the
  builder configuration, once, at the call. Per signal, `OTEL_SDK_DISABLED=true`
  or `OTEL_<SIGNAL>_EXPORTER=none` wins over everything, then `OtlpEndpoint`,
  then `OTEL_EXPORTER_OTLP_<SIGNAL>_ENDPOINT` (used as given) and
  `OTEL_EXPORTER_OTLP_ENDPOINT`. A host that sets one of these variables now
  exports that signal; an invalid endpoint stops startup. `ServiceName` falls
  back to `OTEL_SERVICE_NAME`. Each signal logs one startup event naming the
  source and host. An endpoint over `http` to a host that is not loopback logs one
  Warning per host and port, since `OTEL_EXPORTER_OTLP_HEADERS` travel to it in
  cleartext (RFC 0005).
- New options `IncludeRuntimeMetrics`, `IncludeDatabaseTraces`,
  `IncludeDatabaseMetrics`, `DatabaseProviders`, `AdditionalDatabaseSources`,
  `AdditionalDatabaseMeters` and `IncludeFormattedMessage`, all off by default
  (RFC 0005). The additional driver names are whole names, matched ignoring
  case as OpenTelemetry does: a name with `*` or `?` stops startup.
- `DatabaseActivityInterceptor`, `AddTasselliDatabaseTracing<TContext>()` and
  `UseTasselliDatabaseTracing()` in `Tasselli.Observability.EntityFrameworkCore`
  record one `Tasselli.Database` span per command, with no SQL text and no
  parameters, even when either method is called twice, the host adds its own
  instance or another interceptor replaces the command. Driver spans nest under
  it with any number of interceptors. A span whose command never reached
  execution ends with `error.type` `abandoned` (RFC 0005).
- Driver spans and metrics of Npgsql and SqlClient are filtered to an allowlist
  of tags before export; failed driver spans are not exported (RFC 0005).
- New package dependency `OpenTelemetry.Instrumentation.SqlClient` 1.21.0 in
  `Tasselli.Observability` (RFC 0005).
- Every Tasselli meter and activity source is now subscribed, and a test fails
  when one is not. Hosts that already export gain the metric series of the
  `Tasselli.Auditing`, `Tasselli.Authentication`, `Tasselli.Detection`,
  `Tasselli.Notifications`, `Tasselli.Realtime` and `Tasselli.Mcp` meters, and
  the MCP SDK's `Experimental.ModelContextProtocol` meter and source (RFC 0005,
  #1). A span processor and a metric view remove the caller's tool, prompt and
  resource names, request ids and error text from the SDK's telemetry; the SDK
  metrics lose `mcp.method.name`, `gen_ai.tool.name` and `mcp.protocol.version`;
  the SDK spans keep `mcp.protocol.version` only for a version
  ModelContextProtocol 2.4.0 supports and `_OTHER` otherwise (#1).
- New always-on flow spans for login, refresh, step-up and erasure, audit
  seal, checkpoint and verify, notification publish, realtime delivery and mail
  fan-out, and realtime connect, session check and session end. Tags are
  allowlisted and carry no personal data (#1).
- MCP: every refusal leaves an Error span, a metric and a Warning log. New
  spans `tasselli.mcp.catalog.search` and `tasselli.mcp.transport`, new
  instruments `tasselli.mcp.tool.calls`, `tasselli.mcp.tool.call.duration`,
  `tasselli.mcp.tool.result.size`, `tasselli.mcp.refusals`,
  `tasselli.mcp.catalog.searches` and `tasselli.mcp.transport.requests`, and a
  caller kind tag. `AddTasselliMcpHttp` also records 401 and 403 answers through
  a decorator of `IPolicyEvaluator`, logs a Warning at start when a later host
  `IPolicyEvaluator` replaces it, and counts a request the client aborts as
  `cancelled`. `error.type` is the exception type name without its namespace
  (#1).
- MCP renames: the span `mcp.tool.call` is now `execute_tool {tool}` and the tag
  `mcp.tool.name` is now `gen_ai.tool.name`. Update trace queries and
  dashboards (#1).
- Behavior change: `MapTasselliMcp` removes `traceparent`, `tracestate`,
  `baggage`, `Correlation-Context` and `Request-Id` from `params._meta` before
  the MCP SDK reads the request, so a caller no longer joins, samples or tags
  the server's traces through `params._meta`; HTTP headers follow the request
  correlation trust policy when the host registers request correlation
  (`AddTasselliRequestCorrelation` or `AddTasselliHttpDiagnostics`), otherwise
  ASP.NET Core's default propagator accepts the caller's `traceparent` and
  `baggage`. The SDK span nests under `tasselli.mcp.transport`. The new overload
  `MapTasselliMcp(route, policy, trustCallerTraceContext: true)` keeps the
  caller's trace (#1).
- The OTLP log export keeps only the category, level, event id and trace ids
  of MCP SDK logs (categories `ModelContextProtocol*`): their body, formatted
  message, attributes and exception carry the client name, method and tool
  name the caller chose. Console and other Serilog sinks are unchanged (#1).
- Without `AddTasselliHttpDiagnostics`, spans under the request activity that
  ASP.NET Core starts outside OpenTelemetry were never sampled, so web hosts
  exported no flow or MCP spans. That activity now counts as a root for
  `TraceSamplingRatio`; a caller's `traceparent` flags still decide when it
  continues one. Hosts with HTTP diagnostics are unchanged (#1).
- Documentation: the observability and MCP guides, an OpenTelemetry Collector
  config, Prometheus alert rules and a Grafana dashboard under
  `docs/assets/observability` (#1).
- Document presence: `AddTasselliPresence` registers `IPresence`, a sweep on every
  instance and a session end channel, with `AddTasselliPresenceStore<TContext>` (EF
  Core, over `AddDbContextFactory`) or `AddTasselliPresenceMemoryStore` (one instance
  only) as the store and your own `IPresenceAuthorizer` and `IPresenceScopeSource`.
  The new `Tasselli.Presence.AspNetCore` package maps `MapTasselliPresence` (beat,
  leave and read routes) behind an authorization policy and a rate limit policy that
  must be partitioned per session or subject, and `MapTasselliPresenceHub` with
  `Watch`, `Unwatch` and content-free `changed` notices (`AddTasselliPresenceHub`). A
  session watches on at most `MaximumResourcesPerSession` hub connections of an instance:
  a further `Watch` throws `Presence.Unavailable` before the scope source and the
  authorizer run. The periodic check drops a watch and sends `denied` when the authorizer
  refuses, or after three checks in a row where it throws, times out or answers an
  invalid access.
  The authorizer gives each caller a presence group and the groups it may see, so
  entries and notices of other groups never leave the server. The host must generate
  a migration for the new table `presence_entries` and apply
  `PresenceEntryConfiguration` in its context. A host that does not register presence
  sees no change. (RFC 0003)
- `PresenceUnavailableError` (`Presence.Unavailable`) in the Kernel: a scope source,
  authorizer or store that fails or times out answers 503 through `ToApiResult` and
  `UseTasselliExceptionHandler`, next to `AccessPolicyUnavailableError`. (RFC 0003)
- `ISessionEndCleanup`, a marker for a session end channel that removes stored data
  and closes no hub connection. The realtime start check ignores such channels, so
  `RequireDistributedChannel` and the local-only warning behave as before when only a
  cleanup channel is added next to the local one. (RFC 0003)

- Mail attachments: `OutgoingMail.Attachments` and `MailOutboxItem.Attachments` take up to
  10 `MailAttachment` records, made with `MailAttachment.FromContent` (the bytes travel
  with the mail) or `MailAttachment.FromReference` (a `MailAttachmentReference` of kind,
  record id, revision, length and SHA-256 that names a stored revision). A file is sent
  with `Content-Disposition: attachment` in a `multipart/mixed` root, base64 encoded,
  after the body tree of today; a mail without attachments keeps its MIME byte for byte.
  The default allowlist is `application/pdf`, `application/xml`, `text/xml`, `text/plain`,
  `text/csv`, `image/png` and `image/jpeg`, each bound to its extensions, and PDF, PNG and
  JPEG are checked for their signature. `MailAttachmentOptions.AdditionalMediaTypes` adds
  types with their extensions; the start fails for a type with parameters or for
  `text/html`, `application/xhtml+xml`, `image/svg+xml`, `application/javascript`,
  `text/javascript`, `message/*`, `multipart/*` and `application/octet-stream`. A file
  name has 1 to 120 characters, ends with an extension of its type, is unique in the mail
  ignoring case, and refuses control, format, separator, private-use and surrogate
  characters, noncharacters, path characters, a leading or trailing dot or space and
  reserved device names; a non-ASCII name is written with RFC 2231 encoding. Bounds are 10
  files, 150,000,000 bytes per file and `MaximumTotalBytes` (6 MiB by default) together,
  checked before any token request, and the complete MIME still has to fit
  `MaximumMimeBytes` and the provider limits (`MessageTooLarge`). `AddTasselliMailAttachments`
  configures the options and fails the start when the base64 size of `MaximumTotalBytes`
  exceeds the `MaximumMimeBytes` of a registered SMTP, Graph or Gmail transport. The
  allowlist does not make a file harmless: a CSV formula, script in an XML file opened in a
  browser or JavaScript in a PDF stays the product's responsibility, as the guide says. No
  schema change. Migration: a custom `IMailTransport` or `IMailConnectionTransport` that
  composes MIME itself must add `OutgoingMail.Attachments` (`MailTransportAttachments`,
  `MailMessageComposer.Create(mail, policy)`) or refuse a mail that has them; otherwise the
  files are dropped silently. `SmtpMailTransport`, `ConnectedSmtpTransport`,
  `GraphMailTransport`, `GraphSystemMailTransport` and `GoogleSystemMailTransport` take new
  optional constructor parameters, which breaks binary compatibility: recompile code that
  constructs them. (RFC 0004)
- Attachments by reference: the host registers an `IMailAttachmentSource`, whose
  `OpenAsync(MailAttachmentRequest, ct)` returns the bytes of a revision in the database
  named by `MailAttachmentRequest.DatabaseIndex`, or null. Tasselli reads at most the
  pinned length into one buffer, compares the length and the SHA-256 and fails with a
  `MailAttachmentException` (`Missing`, `Mismatch`, `TooLarge`, `NotAllowed` or
  `Unavailable`) rather than send other bytes. The outbox resolves references on every
  attempt, after rendering and before the item moves to `Submitting`, so a retry, a
  resend and a requeue send the bytes pinned at enqueue or nothing. The default classifier
  adds the reasons `AttachmentNotAllowed`, `AttachmentMissing`, `AttachmentMismatch`,
  `AttachmentTooLarge` and `AttachmentUnavailable`: a missing revision is retried once on
  the first attempt, then fails, and a source that throws or exceeds
  `MailAttachmentOptions.SourceTimeout` (30 seconds) is retried. Referenced bytes are held
  in memory under the node-wide `MailAttachmentOptions.MaximumInFlightBytes` (256 MiB), shared
  by both dispatchers and direct sends: an item reserves its whole length in one step, waits
  in order, and a dispatcher item that waits half its remaining lease goes back to `Pending`
  without spending an attempt, while a direct send fails with `MailFailure.Unavailable`.
  The real peak per item is higher than its reservation: composing the MIME adds base64
  copies, roughly three times the attachment bytes in all.
  `MailTransportAttachments.ResolveAsync` and the disposable `MailAttachmentResolution` are
  the step every adapter runs, and `MailMessageComposer.Create(mail, policy)` refuses a
  reference. (RFC 0004)
- Outbox payload version 2: every new outbox item is stored in a second envelope layout
  that records the database it was written to and holds the attachments. A dispatcher
  refuses a payload whose database differs from the database it read the row in
  (`PayloadUnreadable`). Items queued before the upgrade in the first layout are still read
  and sent. With an `ITenantDatabaseRouter` registered, the writer refuses any item written
  in a context the router does not know (`InvalidOperationException`), with or without
  attachments. The erasure keeps the attachments of other recipients' queued mail when it
  removes the subject from their copy lists, and deleting or redacting a row removes its
  by-value bytes. (RFC 0004)
- Large mail over Microsoft Graph: `GraphMailOptions.LargeMessages` (off by default) sends a
  mail whose base64 MIME exceeds `MaximumRequestBytes` as a draft in the sending mailbox,
  adds its large files in `UploadChunkBytes` ranges (a multiple of 327,680, 3,932,160 by
  default) through upload sessions of up to 150 MB per file, and sends the draft, for the
  connected transport and the app-only sender. The flow needs `Mail.ReadWrite` as well as
  `Mail.Send`, and an application permission of that name reaches every mailbox of the
  directory: scope it to the sending mailboxes with Exchange RBAC for Applications or an
  Application Access Policy. `LargeMessages` requires `MaximumRequestBytes` of at least
  4,000,000. A first step deletes drafts of earlier attempts and looks for the same
  Message-ID in Sent Items, a best-effort check that returns an acceptance without sending
  again; every failure before the send call is `Unavailable` or the usual mapping, with
  the draft deleted, and only the send call can end in `UnknownOutcome`. The connection is
  admitted again after the uploads, right before the send call, so one disabled or revoked
  during the uploads sends nothing. A file that fits
  neither one request nor an upload session (below 3 MiB) fails with `MessageTooLarge`. The
  pre-authenticated upload URL is accepted only on `outlook.office.com` and
  `outlook.office365.com`, gets no `Authorization` header and no redirect, and a host must
  not set `System.Net.Http.DisableUriRedaction`. A draft whose delete also failed stays in the
  mailbox; the guide shows how to find it. The Message-ID, filter and Bcc behaviour of
  Graph drafts is checked against a test tenant before a release, not by the automated
  tests. (RFC 0004)
- Tenant mail outbox: `AddTasselliTenantMailOutboxDispatcher<TContext>` registers a
  hosted dispatcher that passes every database of the `ITenantDatabaseRouter` with
  `TenantDatabasePasses`, one bounded batch per pass, so a busy tenant cannot starve the
  others, with `MailOutboxTenantDispatcherOptions.DatabaseParallelism` (4) and `IdleInterval`
  (30 seconds) next to the `MailOutboxOptions` it reuses. It attaches a work hint to `TContext`
  (`AddTasselliTenantMailOutboxWorkHint<TOtherContext>` and `MailOutboxWorkHintForwarder` cover
  other contexts), keeps sender pauses per database and sender (a pause for the system
  transport is shared), runs the maintenance of each database on its own schedule, skips a
  database that does not map the outbox or whose pass fails, and registers
  `ITenantMailOutbox.For(TenantDatabase)` for enqueuing outside a tenant request. The start
  fails when `AddTasselliMailOutboxDispatcher` is registered as well. `MailOutboxEntry.DatabaseIndex`,
  `MailFailureContext.DatabaseIndex` and `MailDispatchContext.DatabaseIndex` give a
  renderer, locale resolver, classifier and observer the database of the item. No table or
  column changes: apply `MailOutboxConfiguration` and `MailOutboxMarkerConfiguration` to the
  tenant context the dispatcher opens. (RFC 0004)
- Tenant mail erasure: `AddTasselliTenantMailErasure()` runs the mail stage of the subject
  erasure on every database of the router and reports one entry per database, `mail:<index>`,
  under the participant `tasselli.mail`; a database that fails is reported `Failed` and the next
  one still runs. Start fails when `AddTasselliMailErasure<TContext>` is registered as well,
  and when `AddTasselliTenantMailOutboxDispatcher<TContext>` is registered with
  `AddTasselliMailErasure<TContext>`, which would erase one database only.
  (RFC 0004)
- Mail meter: the meter `Tasselli.Mailing` publishes the counters `tasselli.mail.outbox.claimed`,
  `tasselli.mail.outbox.completed` (tag `state`), `tasselli.mail.outbox.sender_paused`,
  `tasselli.mail.attachments.resolved`, `tasselli.mail.attachments.failed` (tag `reason`),
  `tasselli.mail.graph.large_messages` (tag `outcome`) and `tasselli.mail.graph.drafts_deleted`,
  and the histogram `tasselli.mail.attachments.bytes`. No tag carries a database index, tenant,
  sender, address, reference or file name. `AddTasselliObservability` subscribes the meter.
  (RFC 0004)
- Breaking: `IMailConnectionAuthority.ResolveAsync`, `IConnectedMailTransport.SubmitAsync` and
  `IConnectedMailConnectionVerifier.VerifyAsync` take a `short? databaseIndex` right after the
  connection id, because a connection id is unique only within its database. A new
  `MailConnection.DatabaseIndex` carries the database the authority read the connection in, and
  the connected transport and the verifier refuse a connection whose index differs from the
  one they asked for with `MailFailure.InvalidConfiguration` (the verifier throws
  `MailConnectionVerificationException`). Migration: every authority adds the parameter and
  sets `MailConnection.DatabaseIndex` to the `databaseIndex` it was given (null stays null).
  A host with a router looks the id up only in the named database. A host with
  `AddTasselliSingleTenantDatabase` has a router too, so its outbox dispatcher passes 0: an
  authority there that leaves `DatabaseIndex` null fails every connected send from the outbox,
  and the default classifier retries that until `MaxAttempts`, so fix it first. A custom
  `IConnectedMailTransport` or verifier adds the parameter and passes it on. The tenant
  dispatcher passes the index of the database it reads, the single-database dispatcher
  `router.AccountDatabase.Index` (null without a router), and a direct send the value you
  give. (RFC 0004)
- Breaking: the `MailAccessToken` constructor takes `short? databaseIndex` after the connection
  id, and `MailMessageComposer.RequireToken` refuses a token whose `DatabaseIndex` differs from
  the connection's with `InvalidConfiguration`. Migration: a token source passes the connection's
  `DatabaseIndex` into the token and keys its cache on `(DatabaseIndex, ConnectionId,
  ConnectionRevision)`; a cache keyed by connection id alone hands one tenant's token to
  another once ids repeat across databases. (RFC 0004)
- Breaking: `MailOutboxOptions.Lease` defaults to 10 minutes instead of 5, and validation
  requires `Lease >= 2 * SubmitTimeout + 10 * MailAttachmentOptions.SourceTimeout + MaxClockSkew`,
  which is 7.5 minutes with the defaults. The wait for attachment memory lasts up to half of
  the remaining lease and the reads follow it, so even at the minimum valid `Lease` a slow
  source can let the lease expire before `Submitting`: nothing is sent twice, but the attempt
  is spent. Migration: a host that sets `Lease` below that fails the start; raise it, or lower
  `SourceTimeout` (1 second to 5 minutes), and raise `Lease` when sources are slow. A host that sends 150 MB files also raises
  `SubmitTimeout` and `Lease`. (RFC 0004)

- Device key factor for native apps: `StrongAuthenticationMethods.DeviceKey` (16) is a P-256
  key that an iOS or Android app creates in the Secure Enclave or the Android Keystore,
  registers from a fresh native session and later uses to sign a fixed nine-line message
  (`tasselli-device-key/1`, ES256, ASN.1 DER). A verified signature mints the same one-use
  proof as a TOTP code, at MultiFactor, so `X-Tasselli-Step-Up`, `RequireTasselliAssurance`
  and action confirmation tickets work unchanged. It is never PhishingResistant and never a
  sign-in on its own. `AddTasselliDeviceKeys` registers `DeviceKeyOptions` (`Clients`,
  `MaximumPerSubject` 5, `AllowLoginSecondFactor`, `Attestation`, `MaximumAttestationBytes`,
  `EnrollmentLimit`) and `MapTasselliIdentity` maps `POST /factors/device-keys/enrollment`,
  `.../enrollment/complete`, `/step-up/device-key` and `/step-up/device-key/complete` for a
  native session of a listed client. Keys live in the protected account payload; the host
  generates a migration for the nullable `DeviceKeyCount` column of `authentication_accounts`,
  and a row written before reads as zero keys. A host that does not register it sees no other
  change. See the native app guide for the message, the Swift and Kotlin samples and the
  errors. (RFC 0006)
- A key counts for factor management on every client, and for step-up, the action challenge,
  login and MFA compliance only on the native client that owns it, and for compliance only when
  the subject's `AllowedFactors` include `DeviceKey`. `Mfa.AllowedFactors` accepts `DeviceKey`;
  the default stays `Totp | Passkey`. A first key under required MFA issues recovery codes in the
  same completion and answers 409 `Authentication.RecoveryUnavailable` when recovery sessions or
  factor replacement are off, and a host that sets `Mfa.Required` or `RequiredRoles` with
  `DeviceKey` allowed needs `AllowRecoverySessions` and `AllowRecoveryFactorReplacement`, or the
  start fails. `replaces` removes a key of the same client in the commit that adds its
  replacement. A bootstrap enrollment (a subject with no factor) needs `DeviceKey` in
  `AllowedFactors` and the identity policy evaluator; without either it answers 403
  `Authentication.MethodUnavailable`. (RFC 0006)
- Action confirmation: a challenge lists `deviceKey` in `methods` for a session of the client
  that owns a key. `POST /step-up/device-key` takes `actionChallengeId` and the proof it mints
  carries `AuthenticationCompletion.ActionChallengeId`: `POST /action-confirmations/verify`
  accepts a device key proof only for that challenge and refuses an unbound one with 400
  `Authentication.InvalidProof` without spending it, and every other redemption refuses a bound
  proof the same way (`/elevate` with the EF store included). The ticket and its audit detail
  record the method `deviceKey`. `RedeemStepUpAsync` gains an optional `actionChallengeId`. (RFC 0006)
- Login on this device: the native password login body takes an optional `deviceKey` key id.
  With `AllowLoginSecondFactor`, a subject that holds that key on the login's client gets
  `secondFactorRequired` with `deviceKey` first; an unknown or absent key is ignored. The
  routes are `POST /login/native/second-factor/device-key` and `.../complete`. When MFA is
  required and the key is the subject's only allowed factor (global, role, tenant or an RFC 0002
  `RequireMultiFactor` rule), the owning client must sign or use a recovery code, whatever the
  option says; any other client gets a SetupRequired session or 403
  `Authentication.MfaSetupRequired` with `factorElsewhere: true`, also in the flat body of the
  session `/login` route, in `/state` as `mfa.factorElsewhere` and from the action filter when
  MFA is not required. A device key never offers or issues a remembered factor, and a remembered
  grant of another kind never replaces a required key. New Kernel error
  `MfaSetupRequiredError`. (RFC 0006)
- Wire: `/state` `factors.deviceKeys` counts the subject's keys on every client and
  `stepUp.methods` lists `deviceKey` for a session of an owning client. `GET /factors` lists a key as
  `method: "deviceKey"` with `clientId` and `attestation`, and `PATCH` and `DELETE /factors/{id}`
  take a key id. New codes: `Authentication.AttestationRejected` (400),
  `Authentication.AttestationUnavailable` (503), `Authentication.RecoveryUnavailable` (409) and
  `Authentication.ActionChallengeExpired` (409) on the identity routes. The enrollment completion
  body is limited to 4 KB plus the base64url length of `MaximumAttestationBytes`. No device key
  value reaches a browser session. (RFC 0006)
- Attestation: `DeviceKeyAttestationMode` (`None`, `Optional`, `Required`) and the host port
  `IDeviceKeyAttestationVerifier` receive the key, the enroll message and the evidence a client
  sends; Tasselli parses none of it. A rejected verdict refuses the enrollment, and a verifier that
  throws, runs over 10 seconds or returns an invalid verdict answers 503, enrolls nothing and is
  audited and signalled. (RFC 0006)
- Audit, signals and counters: step-up, action and login with a key write
  `Authentication.DeviceKeyVerified` instead of `Authentication.Verified`; enrollment writes
  `Authentication.DeviceKeyEnrolled` or `Authentication.RecoveryDeviceKeyEnrolled`, and a refused
  attestation `Authentication.DeviceKeyAttestationRejected`, a verifier failure
  `Authentication.DeviceKeyAttestationUnavailable`. The signals
  `tasselli.device-key.signature` (Medium), `tasselli.device-key.foreign` (High) and
  `tasselli.device-key.attestation` (Medium) and `tasselli.device-key.attestation-unavailable` (Low)
  are raised at most once per subject, rule and hour per
  process, and the counters `tasselli.device_key.enrollments` (`outcome`) and
  `tasselli.device_key.verifications` (`purpose`, `outcome`) join the `Tasselli.Authentication`
  meter. Counters carry no key id, subject or client; signals carry the subject key and no key id,
  client or address. `IStrongAuthenticationStore` gains the default method `HoldsDeviceKeyAsync`,
  which only the foreign signal reads: a custom store keeps the default `false` and never raises the
  foreign signal for another account's key, and a lookup that throws raises no signal and leaves
  the refusal unchanged. (RFC 0006)
- Breaking: `FactorResetScope.All` changes from 7 to 15 because `FactorResetScope.DeviceKeys` is 8, so
  a trusted factor reset with `All` now removes device keys too. Migration: pass
  `Totp | Passkeys | Recovery` where a reset must keep keys. Enum constants are compiled into the
  caller, so a host or admin package built against 0.34 must be recompiled, not only
  package-bumped: a stale build still passes 7 for `All`, and its reset keeps device keys. (RFC 0006)
- Breaking: the positional record `AuthenticationFactorsStateV2` gains `DeviceKeys`, so its
  constructor changes. Migration: pass the count where the record is built. (RFC 0006)
- Breaking: `ISessionPrincipalSource` gains a `ResolveAsync` overload that takes the native client
  id, a default method that calls the old one. Migration: a custom source that judges MFA overrides
  it; one that does not ignores device keys, which fails closed. (RFC 0006)
- Breaking: the method name of an action verification can now be `deviceKey`. Migration: a custom
  `IActionConfirmationStore` that validates `ActionVerification.Method` with `[a-z0-9.-]` accepts
  `[A-Za-z0-9.-]`. (RFC 0006)
- Migration: `StrongAuthenticationMethods` has a new value, so code that switches over it needs a
  case; `AuthenticationFactorState`, `AuthenticationFactor`, `AuthenticationFactorSummary` and
  `AuthenticationActor` gain members (`DeviceKeyCount`, `ClientId`), and a host
  `IStrongAuthenticationStore` that does not implement summaries keeps working through the payload
  fallback; a custom `IStrongAuthenticationAuthority` that builds its own policies adds `DeviceKey`
  to its step-up methods and sets `AuthenticationActor.ClientId`, or device keys answer
  `Authentication.MethodUnavailable` on that host. (RFC 0006)
- Notes on edges: a blocked subject whose only factor is a key of the login's client is told it is
  blocked after the key signs; the deferred OIDC callback has no native client, so a `Deny` for a
  subject whose only factor is a key ends it as a rejected login; under an RFC 0002
  `RequireMultiFactor` rule a recovery-code session is revoked at its next refresh, as for TOTP
  subjects, so the replacement key is enrolled from it. (RFC 0006)
- Documentation: a device key section in the native app guide with Swift and Kotlin samples, the
  routes in the identity guide, the contracts and audit codes in the strong authentication guide,
  and the signals and counters in the intrusion detection and observability guides. (RFC 0006)

## 0.34.0 (2026-12-14)

- Rename a factor: `PATCH /factors/{factorId}` with `{name}` and
  `StrongAuthenticationService.RenameFactorAsync`. A valid session is enough,
  without a step-up, because the name grants nothing; an impersonation is
  refused, and the route also refuses a restricted session. It writes the audit code
  `Authentication.FactorRenamed`, ends no session and notifies nobody. The
  identity CORS policy now allows `PATCH`. The route is mapped only with an
  `IAuthenticationAttemptLimiter` and allows `TasselliIdentityOptions.FactorRenameLimit`
  renames per subject, 20 an hour by default, then answers 429
  `Authentication.AttemptsExceeded`; without a limiter its `PATCH` answers 405.
  `RenameFactorAsync` takes no limit: a host that calls it from its own
  endpoint limits it itself. Subject erasure deletes the new limit rows.
- `GET /factors` and `AuthenticationFactor` report `lastUsedAt`: when a passkey
  or the authenticator app last completed a sign-in or a step-up, null until it
  does after the upgrade. No schema change. While nodes of the previous version
  still run, any account write they make drops the instants of that account, and
  so does a rollback.
- Action confirmation: `RequireTasselliActionConfirmation` on a minimal API endpoint
  asks the person to type a phrase, to authenticate again or both before the request
  has any effect. Without a valid ticket the endpoint answers a no-store 403 challenge
  (`ActionConfirmationRequiredError`, `Authentication.ActionConfirmationRequired`,
  error type 5); `POST /action-confirmations/verify` turns the challenge into a
  one-use ticket bound to the user, session, context, tenant, action, targets,
  payload and operation key; the handler spends it with
  `ConsumeTasselliActionTicketAsync` in its own transaction, and a lost answer is
  recognised as 409 `Authentication.ActionAlreadyCompleted`. Register it with
  `AddTasselliActionConfirmation` and `AddTasselliActionConfirmationStore<TContext>`,
  place `UseTasselliActionConfirmation` after routing, and map
  `ActionConfirmationConfiguration`, `AuthenticationAuditConfiguration` and
  `AuthenticationAuditActionConfiguration` in your context (and the last one in the
  access chain's identity context): the host generates its own migration for two new
  tables. The assurance wrapper stands aside on such an endpoint, which never redeems
  `X-Tasselli-Step-Up`, and `AcceptTasselliStepUp` on it fails at start. The identity
  CORS policy allows the ticket and operation key headers, `GET /state` reports
  `features.actionConfirmation` when the pipeline is ready, impersonation is
  refused with the new `ImpersonationActions.ActionConfirmation`, and subject erasure
  deletes the new confirmation rows. New audit codes, seven `tasselli.action.*`
  signals and three `tasselli.action.*` counters on the `Tasselli.Authentication`
  meter are listed in the guide. Hashes and exports sealed before 0.34.0 do not change.
- `ConfirmationMode` and `RequireAuthConfirmationError` are obsolete and will be
  removed in 0.36.0; nothing in Tasselli issued or checked them. Tasselli builds with
  warnings as errors, so a host that uses them and does the same fails to build until
  it migrates to `RequireTasselliActionConfirmation` or suppresses CS0618.
  `ErrorType.RequireAuthConfirmation` (5) stays and carries the new challenge.
- Migration from `RequireAuthConfirmationError`: declare the action with
  `RequireTasselliActionConfirmation` and stop returning the old error. A client that
  branches on `error.type` keeps working, but the code changes from
  `Auth.ConfirmationRequired` to `Authentication.ActionConfirmationRequired`, and the
  `actionToken`, `expiresInSeconds` and `mode` members give way to the challenge
  members of `ActionConfirmationRequiredError`.
- Conditional access: `AddTasselliAccess` registers an access policy that adds friction
  by where a request comes from, and `AddTasselliAccessStore<TContext>` registers its
  Entity Framework store. You declare `TasselliAccessOptions.AddressSource`
  (`ClientAddressSource.SocketPeer` or `BffAuthenticated`, with `BffPeers`; no default,
  and start fails without one), name `HostZones` and `HostRules`, and the policy runs at
  login, refresh, tenant entry and step-up. Rules only add friction:
  `RequireMultiFactor`, `RequireFreshStepUp` or `Deny`, never a relaxation (the
  relaxations below are separate options). A gate
  installed at the front of the pipeline resolves the client address once per request
  and refuses nothing: each route answers in its own shape. `AutoInstallGate = false`
  leaves `UseTasselliAccessGate` and an explicit `UseRouting` to you. Start fails when
  the address source is undeclared, when `BffAuthenticated` has no `BffPeers` or no
  forwarding, when `SocketPeer` meets forwarding, when
  `ASPNETCORE_FORWARDEDHEADERS_ENABLED` is on, when `InfrastructureNetworks` or
  `BffPeers` is wider than IPv4 `/8` or IPv6 `/32`, when the policy is invalid, without
  an `IAccessPolicyStore`, when a country list has no `ICountryResolver`, when a filter
  marked `IRequestCorrelationStartupFilter` is registered after it, when
  `CredentialService` holds no coverage (call it after `AddTasselliCredentials`) and when
  the store's context misses `AuthenticationAuditAccessConfiguration`. A request that
  carries `X-Original-For` answers 503 at every point: the BFF must strip it. A gate that
  runs late or is missing answers 503 and raises `tasselli.access.gate.late` or
  `tasselli.access.gate.missing`. (RFC 0002)
- Zones, rules and blocks: `NetworkZone`, `TenantNetworkZone`, `AccessRule`,
  `AccessPoint`, `AccessOutcome`, `ZoneCondition`, `AccessDecision`, `AccessRequest`,
  `IAccessPolicyEvaluator` and `IAccessPolicyStore` in `Tasselli.Authentication.Access`.
  The strongest outcome wins, whatever the order of the rules, and a tenant cannot
  override a host `Deny`. Zones are at least IPv4 `/16` and IPv6 `/48` (`AllowWideZones`
  goes to `/8` and `/32`), private ranges need `AllowPrivateRanges`, and at most 32 host
  zones, 16 tenant zones, 64 host rules and 32 tenant rules are allowed. Source blocks
  refuse a network on every route without a session, at login and at refresh before any
  credential is read: `StandingBlocks` change by deploy with no cap, and runtime blocks
  (`PUT /access/blocks/{id}`) expire within 90 days unless `Permanent`, at most 256 in
  force; `AccessBlockSet.RuntimeCount` counts only those, and an expired block leaves the
  in-memory set at the next refresh while its row stays until the purge. A block at
  refresh answers 401 `Authentication.InvalidSession` and revokes nothing. (RFC 0002)
- Tenant zones and countries: `AllowTenantZones` lets a tenant administrator keep zones,
  deny zones, rules and country lists, written through routes that call your
  `AuthorizeTenantAdmin`. A product that owns its tenants' networks registers an
  `IAccessZoneSource` instead of the store for zones. Host zones are invisible to tenants
  unless `TenantReferable`. `CountryConditions` and `ICountryResolver` add a deny list or
  an allow-only list of countries; a failed resolution under `AllowOnlyCountries` answers
  503 and revokes nothing, and no country is a deny. Countries never grant `Allow`. (RFC 0002)
- Access points: every route without a session reads the gate's decision before its body
  and answers what it gives a wrong credential. A `Deny` at login follows the factor, and
  looks like a wrong password for a subject without one, with the same attempt-limit
  spend and no `Authentication.PasswordRejected` row. Refresh evaluates the policy before
  the token rotates: a host `Deny` revokes the family with the new
  `SessionEndReasons.AccessPolicy` and answers 401 `Authentication.InvalidSession`, a
  host factor on a Primary session answers 401 `Authentication.MfaLoginRequired`, a tenant
  outcome clears the selected context, and an unreadable policy answers 503 with nothing
  revoked. `ReevaluateOnRefresh` is on by default. `/elevate`, step-up and
  reauthentication minting, the assurance wrapper, action confirmation (challenge and
  verification) and impersonation start answer a `Deny` with 403
  `Authentication.AccessDenied` before any proof is redeemed. (RFC 0002)
- A factor outcome at an endpoint raises a floor that every later assurance check of the
  request meets, factor management included: `DELETE /factors/{id}` and
  `POST /factors/recovery-codes` need the level and age the rule asks, so under a factor
  rule a session started with a recovery code cannot replace a lost factor from outside
  the zones, and a subject with no factor can still enroll the first one.
  `RequireTasselliAssurance` gains an overload with a tenant selector,
  `RequireTasselliTenantMfaAsync` evaluates the tenant's rules and redeems an
  `X-Tasselli-Step-Up` proof itself on an endpoint without the assurance conventions when
  a `StepUp` rule matched, `AccessGateFeature` and `GetAccessGate`, `LookupAccessGate`
  and `RequireAccessGate` expose the gate. (RFC 0002)
- Personal access tokens: for a user whom a zone-based host `Deny` rule covers,
  `CredentialService.IssueAsync` refuses `CredentialNetworkMode.Unrestricted` and any
  `AllowList` network outside the admitted zones with `Credentials.InvalidNetworkPolicy`.
  `AddTasselliAccess` replaces the `CredentialService` registration with a factory, and
  `CredentialService` gains a constructor that takes an `IAccessCoverage` and the facts
  source. Tokens issued before keep working until they expire. (RFC 0002)
- Administration: `MapTasselliAccess` maps `/access/zones`, `/access/rules`,
  `/access/countries`, `/access/blocks` and `POST /access/zones/test` behind a MultiFactor
  authentication no older than 5 minutes, with the `AuthorizeTenantAdmin` and
  `AuthorizeHostAdmin` predicates of the options (mapping fails without the one a route
  needs). A caller that `AuthorizeHostAdmin` also admits is held to the host rules alone
  on tenant routes and host routes, so a tenant rule cannot lock the host out. The zone
  test route allows `ZoneTestLimit` (30 a minute) per subject. The identity CORS policy
  allows `PUT`, and impersonation is refused with the new
  `ImpersonationActions.AccessAdministration`. (RFC 0002)
- `GET /state` reports `access`, `{ zone, reason }`, when access is registered: the host
  zone of the request address, and with `?tenantId=` the reason a tenant refuses the
  session. No network is ever sent. Errors: `Authentication.AccessPolicyUnavailable`
  (503, `AccessPolicyUnavailableError`), `Authentication.InvalidNetworkZone` and
  `Authentication.InvalidAccessRule` (400). `BffClientIpFeature` gains `Peer`, and
  `AuditCanonicalWriter` gains `TaggedHash`. (RFC 0002)
- Audit: `Authentication.AccessEvaluated` for every login, refresh, step-up and tenant
  entry decision that is not `Allow` (a decision that refuses nothing is written once per
  point, session, tenant and outcome per hour), hourly rows for blocked and
  country-denied requests without a subject, `Authentication.NetworkZoneChanged`,
  `Authentication.AccessRuleChanged`, `Authentication.SourceBlockAdded`,
  `Authentication.SourceBlockRemoved` and a daily `Authentication.StandingBlocksSnapshot`.
  The detail goes in `authentication_audit_access` and enters the chain hash under its own
  tag only when present, so hashes and exports sealed before 0.34.0 do not change. Source
  partitions go to `authentication_audit_access_sources`, outside the hash, only with
  `CaptureIpAddress`. (RFC 0002)
- Detection and metrics: the signals `tasselli.access.deny`, `.zone.widened`,
  `.address.unknown`, `.address.dominant`, `.block.hit`, `.block.standing`,
  `.block.permanent`, `.country.denied`, `.gate.late`, `.gate.missing` and
  `.zone.dangling`, and the counters `tasselli.access.decisions`, `.unknown_address`,
  `.zone_store.errors`, `.block.hits`, `.country.denials`, `.country.unknown`,
  `.audit.errors` and `.refusals.dropped` on the `Tasselli.Authentication` meter. (RFC 0002)
- Four new tables, which the host migrates: `authentication_network_zones`,
  `authentication_access_rules`, `authentication_audit_access` and
  `authentication_audit_access_sources`. Tasselli ships no migration: apply
  `NetworkZoneConfiguration`, `AccessRuleConfiguration`,
  `AuthenticationAuditAccessConfiguration` and, with `CaptureIpAddress`,
  `AuthenticationAuditAccessSourceConfiguration` (and the first and third on the access
  chain's identity context) to your context, generate the migration and deploy it with the
  new code; until the tables exist, routes without a session answer 503 after 5 minutes.
  Grant the application principal `INSERT` and `SELECT` on the two audit tables and the
  sealer `SELECT` on `authentication_audit_access`
  (see the audit trail guide). Subject erasure deletes the `access.zone-test.subject`
  limit rows and clears the author key of a runtime block. Nothing changes for a host
  that does not call `AddTasselliAccess`. (RFC 0002)
- Remembered factor: `TasselliAccessOptions.RememberedFactor` (`RememberedFactorOptions`:
  `AcknowledgeWeakerLogin`, `Zones`, `Lifetime`, `ExcludedRoles`, `MaximumPerSubject`)
  lets a device that completed a TOTP or a passkey inside a listed host zone skip the
  second factor on its next primary login from that zone. It is off by default and
  weaker on purpose, so it needs the acknowledgement. The client asks with
  `rememberFactor: true` on the TOTP or passkey second-factor request
  (`LoginStart.RememberFactor`; never after a recovery code) and the second-factor
  answer offers it with `rememberFactorOffered` and `rememberFactorScope`
  (`LoginStep.RememberFactorOffered`, `RememberFactorScope`) whenever the address is
  inside a listed zone, whatever the access outcome and the subject's roles, which only
  the issue checks, so the offer tells neither before a session exists. The secret is 32 random
  bytes of which only the SHA-256 is stored, and it is shown once: in the
  `{CookiePrefix}rf` cookie (`SessionHttpTransport.RememberedFactorCookie`, `HttpOnly`,
  `Secure`, `SameSite=Strict`, `Max-Age` of what is left) on the browser profile, and in
  `rememberedFactor: { token, expiresAt }` (`LoginStep.RememberedFactor`) on the native
  one. A primary login (password, email link, OIDC) presents it in that cookie or in the
  `X-Tasselli-Remembered-Factor` header (`SessionHttpTransport.RememberedFactorHeader`,
  `LoginStart.RememberedFactor`), and `useRememberedFactor: false`
  (`LoginStart.UseRememberedFactor`) opts out. A grant admits a login only for the same
  account, unexpired and unrevoked, at the account's current `SecurityVersion` and
  `CredentialVersion`, inside its zone with the zone's networks unchanged, under an
  `Allow` outcome, with no excluded role and no Recovery login; otherwise the second
  factor is asked as before, with the same answer. The session is MultiFactor with the
  factor's method, authenticated at the older of the two instants, never satisfies a
  step-up proof or an action verification, leaves `lastUsedAt` alone and ends with its
  grant. (RFC 0002)
- Any network: `RememberedFactorOptions.AnyNetwork`, with its own
  `AcknowledgeAnyNetworkLogin`, also remembers a device whose login was not inside one
  listed zone ("trust this browser"). That grant records no zone, is honored on any
  address, and `Zones` may be empty; a login inside a listed zone still gets the
  zone-bound grant. The offer reports which one in `rememberFactorScope`, `"zone"` or
  `"anyNetwork"`. A rule that asks for a factor still wins. A stolen secret of this
  kind works from anywhere until the grant expires, 30 days at most, or is revoked, so
  prefer passkeys for people on many networks. (RFC 0002)
- Remembered factor model: `IRememberedFactorStore`, `RememberedFactorGrant`,
  `RememberedFactorIssue` and `RememberedFactorRejection` in
  `Tasselli.Authentication.Access`; `AddTasselliAccessStore<TContext>` registers the EF
  store. `SessionAuthentication` and `AuthenticationCompletion` gain init members
  `RememberedFactorId`, `RememberedFactorZoneId` and `RememberedFactorZoneFingerprint`,
  and the completion `RememberedFactorExpiresAt`, kept inside the protected
  authentication, so no column changes and a rollback to 0.33 drops them. A node that
  runs 0.33 treats a remembered session as full MultiFactor: turn the option on only
  once every node runs 0.34.0. (RFC 0002)
- Remembered factor at refresh: a session a grant admitted is checked against its
  grant at every refresh, also with `ReevaluateOnRefresh` off and also after the option
  is switched off, which ends every remembered session. The family is revoked and the
  answer is 401 `Authentication.MfaLoginRequired` when the grant is revoked, evicted,
  expired or another subject's, when a version of the account changed, when its zone is
  unlisted or edited, when a role is now excluded, when an any-network grant's option is
  off, and when a zone-bound session is refreshed from outside its zone, which also
  raises `tasselli.access.remembered.outside`. A session's absolute expiry is clamped to
  its grant's. A host non-`Allow` outcome ends it, and a tenant one makes it count as
  Primary for that request. (RFC 0002)
- Tenant opt-in: `AllowTenantRelaxation` (needs `AllowTenantZones`) lets a tenant
  accept the host's relaxations through `GET` and `PUT /access/tenant-settings?tenantId=`
  with `{ acceptRelaxations }`, behind MultiFactor within 5 minutes and your
  `AuthorizeTenantAdmin`; a missing member is 400 and writing the stored value changes
  and audits nothing. It is stored as the reserved row `:settings` of
  `authentication_access_rules` (written only while true, never listed, never counted
  toward the 32 rules), audited as `Authentication.AccessRuleChanged`, and raises
  `tasselli.access.zone.widened` when it turns on. In a tenant that did not accept,
  a remembered session counts as Primary for `RequireTasselliTenantMfaAsync`, tenant
  entry, tenant step-up floors and the tenant check at refresh, and `ZoneStepUp` does
  not lengthen its step-up. `AccessTenantPolicy` gains `AcceptRelaxations`,
  `AccessTenantSnapshot` gains `AcceptRelaxations` and `RelaxationsApply`, and
  `IAccessPolicyStore` gains `GetTenantSettingsAsync` and `PutTenantSettingsAsync`, so a
  custom store implements both. (RFC 0002)
- Longer step-up inside a zone: `TasselliAccessOptions.ZoneStepUp`
  (`ZoneStepUpOptions`: `AcknowledgeWeakerStepUp`, `Zones`, `MaximumAge`, more than
  `StepUpMaximumAge` and at most 1 day) makes a step-up check accept an older
  authentication, up to `MaximumAge`, for two instants only: the session's own
  authentication time and the start of an elevation window, each recorded with the zone
  it happened in (`SessionAuthentication.StepUpZoneId`, `SessionElevation.ZoneId`,
  `SessionStart.StepUpZoneId`, `SessionElevationRequest.StepUpZoneId`) and used only by a
  request inside the same listed zone. It lifts a cap, never an age an endpoint declares,
  and never applies to an action's age, `TicketLifetime`, factor management, recovery
  code regeneration, the start of an impersonation, an endpoint that only accepts a
  proof, a remembered, recovery or impersonation session, a session started by the
  proof-based session `/login`, a tenant that did not accept, or a request whose access
  decisions are not all `Allow`. The zone id is recorded without a fingerprint. A check
  that passes only because of the longer age writes an `Authentication.AccessEvaluated`
  row with outcome `allow`, at most once per session and tenant per hour per node. (RFC 0002)
- Forget remembered devices: `DELETE /remembered-factors` revokes only the grant the
  device presents, with no fresh factor, and `DELETE /remembered-factors/all` revokes
  every grant of the user behind MultiFactor within 5 minutes and the host rules alone.
  Both answer `{ revoked }`, expire the `rf` cookie, are refused in impersonation with
  `ImpersonationActions.AccessAdministration`, and are mapped by `MapTasselliIdentity`
  only with `RememberedFactor`. `POST /revoke-all` and `InvalidateSubjectAsync` now also
  revoke every live grant of the subject in the same transaction, and `POST
  /revoke-others` revokes every grant but the one the asking device presents.
  `InteractiveSessionService.RevokeOtherSessionsAsync`, which knows no device, revokes
  them all, the caller's own included. Eviction at `MaximumPerSubject` writes one
  `Authentication.RememberedFactorRevoked` row per grant. (RFC 0002)
- `GET /state` reports `access.rememberedFactor`, `{ active, expiresAt, scope }`, only with
  `RememberedFactor`, and `access.relaxations`, the list of `rememberedFactor` and
  `zoneStepUp` that would apply to the session at its address now, with either option set;
  never a secret, a zone id or a network. The identity CORS policy allows
  `X-Tasselli-Remembered-Factor` only with `RememberedFactor`. `AuthenticationStateV2` stays
  version 2. (RFC 0002)
- Start fails when `AllowTenantRelaxation` is on without `AllowTenantZones`; when
  `RememberedFactor` lacks `AcknowledgeWeakerLogin`, has no zone and no `AnyNetwork`, sets
  `AnyNetwork` without `AcknowledgeAnyNetworkLogin`, has a `Lifetime` outside 1 hour to 30
  days or above `SessionMaximumAuthenticationAge`, has a `MaximumPerSubject` outside 1 to
  20, invalid `ExcludedRoles` or no `IRememberedFactorStore`; when `ZoneStepUp` lacks
  `AcknowledgeWeakerStepUp`, has no zone or has a `MaximumAge` that is not above
  `StepUpMaximumAge` or is above 1 day; and when a zone listed for either option is
  unknown, a tenant zone, a block or repeated. With `RememberedFactor`, `AddTasselliAccessStore`
  also fails unless the context maps `RememberedFactorConfiguration` and
  `AuthenticationAccountConfiguration` and the context of the EF session store maps
  `RememberedFactorConfiguration` to the same table name and schema, on the same data
  source and database, and maps `AuthenticationAuditAccessConfiguration`. (RFC 0002)
- Audit and signals: `Authentication.RememberedFactorIssued`, `.Used`, `.Rejected` (reason
  `expired`, `version`, `outsideZone` or `policy`) and `.Revoked`, detail kinds
  `remembered-issued`, `remembered-used`, `remembered-rejected` and `remembered-revoked`
  in `authentication_audit_access` with the host zone id, null for an any-network grant.
  An `Allow` that used a relaxation is now audited. The signal
  `tasselli.access.remembered.outside` (`SecurityRules.AccessRememberedOutside`, Medium) rises
  when a grant is used outside its zone, `tasselli.access.zone.widened` also rises when a
  tenant turns on `acceptRelaxations`, and the counter `tasselli.access.relaxations` counts
  `remembered_factor` and `zone_step_up` by `issued`, `used`, `rejected` and `revoked`.
  `tasselli.access.audit.errors` gains the operations `purge_remembered`,
  `remembered_issue` and `remembered_rejected`; a grant or a refusal row the login
  cannot write is counted and logged and never fails the login. (RFC 0002)
- Upgrade: with `RememberedFactor` the host migrates a fifth table,
  `authentication_remembered_factors`. Tasselli ships no migration: apply
  `RememberedFactorConfiguration` and `AuthenticationAccountConfiguration` to the context
  of `AddTasselliAccessStore`, `RememberedFactorConfiguration` and
  `AuthenticationAuditAccessConfiguration` to the context of the EF session store, which
  must reach the same table (same schema, same database and connection string), generate
  the migration and deploy it with the new code. The table holds
  the hash of each secret, never the secret; the access hosted work deletes rows 30 days
  after they expire or are revoked, and subject erasure deletes them. Hosts that decorate
  the EF session store, or log HTTP headers and cookies, should read the operations notes
  of the guide. Turn `RememberedFactor` off and let the sessions refresh, or revoke every
  session, before removing `AddTasselliAccess`: without it nothing checks a remembered
  session, which then lives as full MultiFactor until its grant would have expired.
  Nothing changes for a host that sets none of `RememberedFactor`, `ZoneStepUp` and
  `AllowTenantRelaxation`: no table, route, header, CORS entry, answer member or start
  failure, and the optional inputs `rememberFactor` and `useRememberedFactor` are
  accepted and ignored. (RFC 0002)
- Security: a TOTP code is accepted only in its own 30 second step and, for a code
  that changed while it was typed, during the first 10 seconds of the next step. A
  code of a step that has not started yet is refused, where it was accepted before
  one step ahead, and the previous step is refused from the tenth second on. An
  authenticator app whose clock runs ahead must sync it. No API or schema change.
- Fix: a stored TOTP secret that is not valid Base32 made every TOTP sign-in and
  step-up of that account fail with a server error. It now verifies no code, so the
  person gets the wrong-code answer and can still use a recovery code, and each such
  verification counts in `tasselli.authentication.undecodable_totp_secrets` on the
  `Tasselli.Authentication` meter. Lowercase letters, spaces and trailing `=`
  padding, common in imported secrets, are now accepted as the same key, and so is
  a secret whose length is not a multiple of 8 characters (for example 20): the
  bits after the last whole byte are ignored, as authenticator apps ignore them,
  where non-zero bits there used to refuse the secret. Tasselli
  writes only secrets it generates, which are always canonical; a host that imports
  secrets into its own store must check them before writing.
- Fix: `POST /action-confirmations/verify` accepts a body that omits `phrase`, as the
  action confirmation guide always said, for a challenge that asks for an acknowledgement
  only. The body was rejected unless it carried an explicit `phrase: null`; the phrase now
  defaults to null.
- Fix: `MapTasselliIdentity` fails the start when `StrongAuthenticationOptions.Methods`
  lists `Passkey` and no `IPasskeyVerifier` is registered, where every passkey route
  answered 500. Upgrade: call `AddNativePasskeys` or register a verifier, or remove
  `Passkey` from `Methods`.
- Behavior change: an authentication too old for an endpoint requirement,
  `RequireCurrentAssuranceAsync` or factor management answers 401
  `Authentication.StepUpRequired` when the account holds a TOTP or a passkey that the
  step-up accepts and the step-up policy allows a step-up from the existing session,
  since a TOTP or passkey proof resolves it. It answered
  `Authentication.ReauthenticationRequired`, which now means that only a password or
  provider reauthentication, or a new login, resolves it: an account without such a
  factor, a first factor enrollment, a policy without
  `AllowStepUpFromExistingSession`, or an impersonation session. Login completion, the Primary step-up and the
  session policy are unchanged.
- Fix: the 400 `Authentication.InvalidInput` of an action endpoint names the operation
  key format, 16 to 128 characters from `A-Z`, `a-z`, `0-9`, `_` and `-`, in its
  description.
- Behavior change: a step-up proof that passes every check (made for this session,
  unexpired, unspent, minted for step-up) but is below the level the request needs, or
  below the session's own assurance, is spent once per request, and the request gets
  the answer it gets without a proof, typically 401
  `Authentication.StepUpRequired`, where it answered 400 `Authentication.InvalidProof`
  and stayed unspent. It applies wherever Tasselli reads the step-up header:
  `RequireTasselliAssurance`, `AcceptTasselliStepUp`, `RequireTasselliTenantMfaAsync`,
  the session revocation routes and `POST /action-confirmations/verify`. Every other
  refused proof still answers 400 `Authentication.InvalidProof`, alike.
  `StrongAuthenticationService.RedeemAsync` is unchanged.

## 0.33.3 (2026-12-11)

- `NativePasskeyOptions.BrowserAndroidOrigins`: an opt-in, exact-match list of
  `android:apk-key-hash:` origins that browser and BFF sessions also accept, for
  an Android app that shows the site in a WebView. It covers passkey sign-in,
  second factor, step-up and enrollment. Empty by default, which changes
  nothing; a malformed entry stops the host at start.

## 0.33.2 (2026-12-11)

- Provider reauthentication can accept a recent provider session, per
  provider and only on opt-in: `OidcProvider.ReauthenticationFreshness =
  RecentSession` with `ReauthenticationMaximumSessionAge` (1 minute to
  `StepUpMaximumAge`, checked at start) accepts an `auth_time` within that age,
  possibly before the begin, and asks the provider only for the essential
  `auth_time`, without `prompt=login` or `max_age=0`. It is for providers that
  do not support forced reauthentication, such as Google, and it is weaker than
  a fresh login or a password, passkey or TOTP step-up; start logs a warning
  for each such provider. `auth_time` stays mandatory and `iat` never replaces
  it. The proof is marked: `RecentProviderSession` on the completion and on
  `VerifiedAuthentication`, `ValidatedOidcReauthentication.Freshness`, and the
  audit code `Authentication.VerifiedRecentSession`. A host with its own
  `IOidcReauthenticationAuthority` passes the freshness to the new
  `CompletePrimaryStepUpAsync` overload with `recentProviderSession`. The
  default `FreshLogin` keeps the 0.33.1 behaviour, and its proofs keep the
  0.33.1 stored shape. No schema change.
- Fix the identity HTTP page, which said Google honors `max_age`: Google sends
  `auth_time` only with the Session age claims setting of a verified app in
  production and cannot be asked for a fresh login, so the default
  `FreshLogin` always refuses it. The page now describes both freshness modes, the Google setup and
  the Microsoft Entra ID `auth_time` claim for `FreshLogin`.

- Fix response padding of password reset, email link and email confirmation
  requests. The padding ended on a timer tick, so the total kept the
  request's own work time modulo the tick (about 1 ms on Linux and macOS,
  about 15.6 ms by default on Windows). On all three requests, one that skips
  the intent and mail (an unknown login, a full limit, or a decoy account on
  reset and email link) could be told apart by timing from one that sends it,
  which allowed account enumeration. The padding now stops its timer a fixed
  margin early (4 ms; 20 ms on Windows, one default tick more) and waits the
  rest in a short spin, so it ends at the minimum rather than on a timer tick,
  unless the work itself takes longer or a loaded machine wakes it later than
  the margin. It no longer ends before the minimum. Measured on macOS; on Windows the margin comes from the
  default tick and has not been measured. No option or schema change.

- Split the integration tests into one test project per area, so each
  package is covered by the suites that use it and the solution runs them in
  parallel; `verify --platform-tests`, `postgres` and `sqlserver` run every
  project that holds such tests. No API or behaviour change; the shipped
  assemblies now grant `InternalsVisibleTo` to the new test projects.

- Fix recovery code verification: a malformed code (wrong length, a non-hex
  character, blank or over 128 characters) answered `InvalidProof` without
  recording the failed attempt, which left the challenge unusable. It now
  counts as a failed attempt and the challenge can be retried, as with a
  wrong TOTP code. A blank code is `InvalidProof` instead of `InvalidInput`.

- Fix `Totp.Compute`: a `digits` value outside 6 to 8 threw an
  `ArgumentOutOfRangeException` whose `ParamName` was `step`. It now names
  `digits`; a negative step still names `step`.

- Fix `TenantDatabaseWorkHintInterceptor`: a transaction disposed without a
  commit raises no rollback event, so its pending hint stayed and the next
  save outside a transaction, or the next commit, on the same context hinted
  for rows that were never committed. The hint now belongs to the
  transaction that saved the rows and is sent only when that transaction
  commits.

- Fix `LoginFlowService.StartDeferredAsync`: an `AccountResolution` whose
  status is not a defined `AccountResolutionStatus` was treated as active and
  started the login. It is now refused with `Authentication.InvalidInput`.
  The built-in OIDC login already refused it before the call.

- Fix the assurance wrapper on an impersonation refusal that a host's
  authority or store raises through the public `StrongAuthenticationException`
  constructor: it answered 409 with no error object, and a custom
  `WriteDenial` received `null` for the error. It now answers the same
  `Impersonation.ActorRefused` denial as the wrapper's own refusal.

- Stop recording an overrun for an email link or password reset request that
  took exactly its minimum duration: `tasselli.email_link.overruns` and
  `tasselli.password_reset.overruns` now count only requests that took longer.

- Pin the OpenID Connect dependency's `Microsoft.Bcl.Cryptography` transitive
  package to patched 10.0.16 (CVE-2026-128145).

- Count a run of slashes as one in honeypot paths, so a probe such as `//.env`
  or `//wp-admin/` is a hit; an encoded slash (`%2F`, which the server leaves
  encoded in the request path) counts as a slash, so `/.env%2F` is a hit too.
  A configured path with repeated or encoded slashes is normalized too: if it
  now names a mapped endpoint, startup fails.

- Name the 180-character limit in the mail sink's refusal of a sender domain
  that is too long; the message used to mention only the allowed characters.

- Refuse an elevation of an impersonation session in
  `EfInteractiveSessionStore.ElevateSessionAsync` too, with
  `Impersonation.ActorRefused`, as `InteractiveSessionService.ElevateAsync`
  already does: a direct store call could open a window that outlived the
  impersonation's absolute limit.

## 0.33.1 (2026-12-04)

- Fix provider reauthentication's `returnPath`: it may carry a query, so a
  step-up returns to the page that asked for it. The path stays local: at most
  512 characters, no scheme, no `//` or `\`, no `#`, no control character, no
  `%` before the query, only RFC 3986 query characters after it, and no
  encoding of `/`, `\`, `%` or a control character. The begin route and the
  OIDC bridge check it, and the bridge again on the stored context at the
  callback. Every other OIDC flow still refuses a query.
- Fix provider reauthentication for Google links and tokens that use the bare
  issuer `accounts.google.com`, which Google documents next to
  `https://accounts.google.com`: the Google profile accepts both in ID tokens,
  and the bridge and the reauthentication authority compare them as the https
  one. Only these two exact strings are equivalent.
- A provider reauthentication refused because the ID token has no `auth_time`
  now logs a warning that names the provider and the claim. The requirement is
  unchanged. The identity HTTP page describes how to add `auth_time` as an
  optional claim in Microsoft Entra ID.
- Fix `UseBffClientIp` registered twice: the second run found the secret
  header already removed and replaced `BffClientIpFeature` with one without
  `AuthenticatedAddress`, while `RemoteIpAddress` kept the forwarded address.
  A request that already carries the feature keeps it; the secret header is
  still removed, even under a feature set by host code before the middleware.

## 0.33.0 (2026-12-03)

- Breaking: a subject erasure run is `Incomplete` while a detection rerun is
  owed and when `AccountRecreated` is true; both used to answer `Completed`.
  `SubjectErasureReport.RerunAfter` is new: the longest `RerunAfter` of any
  store. The detection stage counts its delay from the erasure event, so a
  rerun with the same `ErasureId` once `FlushInterval` has passed returns no
  `RerunAfter` and completes, while an earlier one returns the time left;
  before, every rerun asked for another, and a host that obeyed it never
  stopped.
- Breaking: a declared store a product participant leaves out of its result is
  reported `Failed` with the new `Erasure.StoreNotReported` and the run stays
  `Incomplete`; it used to be filled in as `Done`. Return one entry per
  declared store on every run, zeros included.
- Breaking: `AddTasselliDetectionErasure<TContext>` throws
  `InvalidOperationException` when `AddTasselliSecurityAlerts` is not
  registered first or uses another context; a detection stage over a context
  without signals used to report `Done`.
- Breaking: the identity stage of a subject erasure no longer deletes the
  login-keyed attempt limits of a login that `IAuthenticationAccountResolver`
  maps to another account now (a recycled address resets that person's limiter
  no more). Such logins, and logins the resolver failed to check, are counted
  once per normalized login in the new `SubjectErasureReport.LoginsSkipped`. A
  resolver that throws now leaves `action_limits` `Partial` and the run
  `Incomplete` instead of `Completed`. `ILegacySubjectEraser` now skips every
  login the resolver maps to the replacement account, so a re-enrolled
  subject's current login keeps its limits. Hosts without a resolver are
  unchanged.
- Breaking: `MailOutboxConfiguration` maps a new nullable
  `SubjectKey` column (64 characters) on `mail_outbox` with an unfiltered
  index. Generate and apply the migration before deploying; it holds one
  `AddColumn` and one `CreateIndex` on SQLite, PostgreSQL and SQL Server.
  Without it every enqueue fails, and so does the mail erasure. A host that
  cannot add the column yet calls `Ignore(r => r.SubjectKey)` in the
  `customize` hook and keeps the spelling-only erasure.
- Behavior change: a subject erasure preview text of 1 or 2 characters is
  skipped instead of refusing the whole request, and counted in the new
  `SubjectErasureReport.PreviewTextsSkipped`; the other request limits are
  unchanged. The length counts UTF-16 code units, so a two-ideograph name or a
  single emoji is skipped too, and a run with skipped texts still answers
  `Completed`: check the count and mask those names yourself.
- Behavior change: a decoy run of the mail stage no longer counts the decoy's
  own mail: rows in flight or with an unreadable preview used to report
  `Pending` or `Unreadable`, which told the decoy apart from a subject with
  nothing to erase.
- Behavior change: audit retention picks the capture switch it keeps as
  `ChainAuditCapturePolicy` does: it groups switches by their parsed pattern
  rather than by the raw entity key, and only switches the policy trusts
  (current payload format, matching content hash, an "off" with its pending or
  seal row) count. A newer switch the policy ignores no longer lets retention
  retire the one the policy uses, and an untrusted switch dated ahead no longer
  stops a run.
- `MailOutboxItem.Subject` names the account a mail is for; the outbox stores
  only its account key. The mail stage of the subject erasure finds every row
  keyed to the subject whatever its recipient spelling, with its delivery log
  rows (through `OutboxItemId`) and its preview, and clears the key when it
  redacts the row. An outbox row keyed to another subject is never deleted or
  redacted by spelling; its delivery log rows are kept only while their outbox
  row exists and the log maps `OutboxItemId`, otherwise they are redacted by
  spelling as before. Rows without a key keep the spelling match. Notification and
  digest mail carry the subject; set it on the mail you enqueue yourself.
  `SubjectErasureStoreReport` gains `MatchedBySubjectKey`, `MatchedByText` and
  `Protected`, which counts rows at a named spelling that belong to another
  subject.
- `SubjectErasureOptions.StopProductsAfterFailure`, off by default, stops the
  `Product` participants not yet run after the first participant with a
  `Failed` store. Their stores are `Skipped` with the new
  `Erasure.ParticipantNotRun`, the run is `Incomplete` and a rerun with the
  same `ErasureId` runs them; Tasselli stores, the identity stage and the
  second notification and mail pass always run.
- `SubjectErasureContext.EarlierStores` holds the store reports of the run
  before a participant's call, in report order.
- The subject erasure guide moved from the access context page to its own
  page, "Erase a data subject", with the request limits, erasing in slices
  under one `ErasureId`, the status table, the rerun rule, the stage and
  participant order and the mail spelling warning.
- Provider-only users can reauthenticate at their OIDC provider and get a
  Primary step-up proof, so a TOTP or passkey enrollment raises their session
  to MultiFactor instead of answering `signInAgainForMfa`.
  `AddTasselliIdentityOidcReauthentication(challenge)` registers
  `TasselliOidcReauthenticationAuthority` as the `IOidcReauthenticationAuthority`
  unless the host registered its own, and `MapTasselliIdentity` then maps
  `POST /reauthentication/external/{providerId}/begin` (`{returnPath}`, answers
  `{authorizationUrl}`) and `POST /reauthentication/external/complete` (answers
  `{proof, assurance, expiresAt}`). The challenge delegate starts the provider
  redirect, for example with `OidcLoginBridge.BeginAsync`. Only providers with
  `SupportsReauthentication` that the subject is linked to are offered; the
  expected issuer and subject come from the stored link, the context binds the
  session, its client and the account versions read at begin, the callback
  records a single-use handoff (a one-time intent and the sealed
  `__Host-tasselli-reauthentication` cookie) and the proof carries the
  provider's `auth_time`. Native sessions use the overload with
  `beginNative` and `completeNative`: begin reads `{clientId}` and answers the
  SDK challenge `{challengeId, nonce, expiresAt}`, bound to the native session's client, and
  `POST /reauthentication/external/{providerId}/native/complete` validates the
  SDK token and answers the proof in the same token-authenticated request.
  `returnPath` must be a local path. Start fails when the `ILoginProviderLinks`
  keeps the default `FindLinkAsync`. Begin takes the new `external.reauth` and
  `external.network` limits, as does each native completion. Needs an
  `IOneTimeIntentStore`.
- `ILoginProviderLinks.FindLinkAsync(subject, providerId)` returns the stored
  `LoginProviderLink(Issuer, ExternalSubject)` of a subject, or null with no
  link or more than one. The default throws `NotSupportedException`; implement
  it to use provider reauthentication.

### Upgrade to 0.33.0

- Generate and apply the `mail_outbox` migration before deploying: one
  `AddColumn` for the nullable `SubjectKey` column and one `CreateIndex`.
  Without it every enqueue and the mail erasure fail. A host that cannot add
  the column yet calls `Ignore(r => r.SubjectKey)` in the `customize` hook and
  keeps the spelling-only mail erasure.
- Register `AddTasselliSecurityAlerts` over the same context before
  `AddTasselliDetectionErasure<TContext>`: the registration now throws
  otherwise.
- Hosts that read the subject erasure status treat `Incomplete` as not
  finished: a run is `Incomplete` while a detection rerun is owed (rerun with
  the same `ErasureId` after `RerunAfter`), when `AccountRecreated` is true,
  when a product participant leaves a declared store out of its result
  (`Erasure.StoreNotReported`) and when the `IAuthenticationAccountResolver`
  throws. Product participants return one entry per declared store on every
  run, zeros included.
- A `Completed` run can still leave data a host must handle: check
  `PreviewTextsSkipped` (preview texts of 1 or 2 characters, mask those names
  yourself), `LoginsSkipped` (logins the resolver maps to another account or
  failed to check) and each store's `Protected` (rows at a named spelling that
  belong to another subject).
- Set `MailOutboxItem.Subject` on the mail you enqueue yourself, so the mail
  erasure finds it by the subject's key; mail without it keeps the spelling
  match.
- Hosts that adopt provider reauthentication implement
  `ILoginProviderLinks.FindLinkAsync` and register an `IOneTimeIntentStore`:
  `AddTasselliIdentityOidcReauthentication` fails start with a port that keeps
  the default `FindLinkAsync`. Hosts that do not register it see no change.

## 0.32.0 (2026-12-03)

- Breaking for native clients: a factor enrollment completed under a fresh
  primary proof now replaces the session's access and refresh tokens. A native
  client must store the `accessToken` and `refreshToken` of that enrollment
  response; one that ignores them keeps tokens that no longer work and has to
  sign in again. `POST /factors/totp/enrollment/complete` and
  `/factors/passkeys/enrollment/complete` raise a Primary session to
  MultiFactor, as a new login with the first factor and the new factor would,
  whether MFA is required or optional, when the enrollment carried a step-up
  proof of method Primary: the `proof` of `POST /reauthentication/password` or
  one minted by `CompletePrimaryStepUpAsync`, sent in the step-up header with
  the enrollment begin (recorded on the challenge) or with the completion,
  minted for this session (its binding and its session id) and within
  `StepUpMaximumAge`. A session alone, or one proving only a second factor, is
  never raised, so a session stolen while fresh gains no MultiFactor. The
  session keeps its id, its first-factor method and its authentication time, so
  a recent sign-in or password is still asked for where it was. Every access and
  refresh token issued before the raise stops working (an old refresh token is
  refused without the replay revoke), and the response carries the new
  credentials in the login shape with `signInAgainForMfa: false`: new cookies
  and `csrfToken` on the browser profile, `accessToken`, `refreshToken` and the
  rest of the grant on the native profile. Without the proof, or for a
  restricted, Recovery, MultiFactor or impersonation session, or one changed
  concurrently, the enrollment succeeds with `{signInAgainForMfa}` as before.
  The SetupRequired lift is unchanged and runs first. The store writes one
  `Authentication.SessionAssuranceRaised` audit and observers receive the new
  `SecurityEventKind.SessionAssuranceRaised` with the enrolled factor as
  `Method`. `VerifiedAuthentication` and `ChallengeStepUp` gain `Method` and
  `SessionId`, and `AuthenticationCompletion` gains `SessionId`. New default
  member `IInteractiveSessionStore.RaiseSessionAssuranceAsync`, which a
  third-party store leaves throwing `NotSupportedException` to keep the previous
  behavior; the EF store implements it without a schema change.
- Behavior change: hub connections now close on revocation, on the hub of
  `AddTasselliRealtime<THub>` and the notification hub (a hub only mapped with
  `MapTasselliRealtime` keeps the expiry close). `AddTasselliRealtime` registers every TasselliSession connection in a
  `RealtimeConnectionRegistry`, and the Tasselli services publish a
  `SessionEnd` to every `ISessionEndChannel` after each committed write that
  ends sessions (logout, revocations, invalidation, impersonation, refresh
  replay, password and factor writes, factor reset, erasure, enrollment
  raise), so matching connections are aborted at once. A periodic
  re-authentication (every 60 seconds by default, `Full` or `StoreOnly`)
  bounds a missed end. It is on by default in `Full` mode, so an existing host
  calls its principal source again once a minute per connection; `StoreOnly`
  reads only the session row, and a null interval turns it off.
  `LocalSessionEndChannel` covers one process; several
  hub processes need a distributed channel, and `RequireDistributedChannel`
  fails the start without one. New constructor overloads take
  `IEnumerable<ISessionEndChannel>`; the existing constructors stay and
  publish nothing, and a call that passes a literal `null` in the new
  parameter's position still binds them (the new overloads carry
  `OverloadResolutionPriority(-1)`). Impersonation sessions carry the new
  `InteractiveSessionDefaults.ActorKeyClaim` (`tasselli:actor_key`, the staff
  account key), so their connections close with the staff account's ends.
- Behavior change for single-database hosts: an audit record write (the
  `Records` stream) to a partition that starts with `s{digits}.` but breaks
  the company grammar (`s1.archive`, `s0.legacy`) now fails with
  `Audit.InvalidPartition` and its business change rolls back. Retention
  cannot place such a chain, so its entries would be kept past every retention
  period. In the same deploy, write new records to an unprefixed partition or
  to `s0.c-{companyKey}` (a chain keeps its name: the chain id is hashed into
  every entry). Chains already written stay readable, exportable and
  verifiable, and retention still logs a warning for them on every pass.
- Behavior change for audit verification of a retired chain: a range that ends
  before the chain's origin (`toSequence` below `RetiredThrough`) now reports
  the new issue kind `AuditVerificationIssueKind.RangeRetired` and is not
  valid, on the verify route, from `VerifySourceAsync` and `VerifyBundleAsync`,
  and in `tasselli-audit verify` (status `retired`, exit code 1). Before, it
  was valid with no entry checked. The issue alone does not count on
  `tasselli.audit.verification_failures`. A range ending at or after the origin
  is unchanged, so retention's resume still verifies.
- Behavior change for audit export and verify: a request now passes only when
  the Tasselli assurance wrapper enforced a requirement on it. The new request
  feature `IAssuranceVerifiedFeature` (in
  `Tasselli.Application.Security.StrongAuthentication`) carries the folded
  requirement and is set only after `RequireTasselliAssurance` admitted the
  request. A host whose `RequireStepUp` convention only declared an
  `IAssuranceRequirementMetadata` of its own type used to pass and now fails
  every request; use `RequireTasselliAssurance`. The audit reveal routes check
  the same feature against their `MultiFactor` floor.
- Behavior change: `AddTasselliAuditSealer` (the single-database sealer) now
  refuses to start when the host registers its own `ITenantDatabaseRouter`:
  its partitions name databases, so use `AddTasselliAuditTenantSealer`. The
  built-in single database router still starts with it.
- Add the `Tasselli.Tenancy.EntityFrameworkCore` package (namespace
  `Tasselli.Tenancy`), the per-tenant database contract notifications and the
  audit trail share: `TenantDatabase` with a stable non-negative index,
  `TenantDatabaseAccess` (`Application`, `Sealer`, `Retention`) and
  `ITenantDatabaseRouter`. `AddTasselliSingleTenantDatabase<TContext>()`
  registers the built-in router for one database (index 0 for any context);
  its retention role never falls back to the application principal.
  `RequireTenantDatabaseAccess` adds a check that stops the host before any
  hosted service starts when the router lists a negative or duplicate index,
  omits the account database, or lacks a required retention principal.
  `TenantDatabasePasses` runs background passes per database with
  parallelism, idle backoff, a failure skip and hints, and
  `TenantDatabaseWorkHintInterceptor<TRow>` hints a database after a commit
  of `TRow` rows.
- Add the `Tasselli.Notifications.AspNetCore` package:
  `MapTasselliNotifications(prefix, authorizationPolicy, rateLimitPolicy)`
  maps the inbox routes (list, unread count, mark read, read-all, scopes,
  preferences and digest settings). Both policy names are required; mapping
  throws without them or without `AddTasselliNotifications`.
- Add the notification contracts in `Tasselli.Application.Notifications`: the
  `IInboxAccess`, `IInboxCatalogScope` and `IInboxRecipientDirectory` ports,
  `InboxPublication` and `IInboxPublisher`, `NotificationOptions`, the
  `Notifications.*` error codes and the type key, scope and parameter rules in
  `NotificationKeys`. `AddTasselliNotificationTypes` registers types and
  grants; the host refuses to start on a key registered twice or a type no
  grant covers, and the `tasselli.` type and `tasselli:` scope prefixes are
  reserved. The store, dispatcher and routes follow in this release; the
  existing `IRealtimePublisher` types do not change.
- Add `InboxMessagePattern`, `InboxPluralRules` and the types around them in
  `Tasselli.Application.Notifications`: a plain-text formatter for notification
  texts with named placeholders and `plural` selection (`=N` and the CLDR
  cardinal categories), ICU `DOUBLE_OPTIONAL` apostrophes, value and output
  cleaning, and cuts at a text element boundary. The plural rules for ar, cs,
  de, en, es, fr, hr, it, nl, pl, pt, ro, ru, sk, sl and uk come from a table
  generated from CLDR 49 by `tools/Tasselli.Notifications.Cldr.Tool`; a product
  registers other locales with `InboxPluralRules.With`. The formatter has no
  persistence and nothing to migrate. Syntax and the translator rule for
  `l''{name}` are in the presentation page.
- Add the notification store in `Tasselli.Infrastructure.Notifications`:
  `AddTasselliNotifications<TContext>()`, the eleven tables with
  `(schema, table, customize)` configurations and
  `ApplyTasselliNotifications`, `INotificationWriter` (prepare outside the
  transaction, publish inside it), `IInboxPublisher`, the catalog snapshot
  cache with the last good snapshot on an outage, texts in the recipients'
  locales with a fallback chain where only the default base pattern can fail
  a publication, the store guard (`Notifications.WrongStore`), and
  `INotificationInbox` with `JoinedAt` visibility, a keyset cursor per
  database, the account scope merge, mark read, read-all watermarks,
  preferences and digest settings. New `NotificationOptions` members:
  locales, catalog authority, cache duration and timeout,
  `MaxGroupRecipients` (default 10 000, 1 to 1 000 000, checked at start) and
  an optional per-publisher `PublishBudget`, off by default, that throws
  `ActionLimit.Exceeded` before anything is added. `NotificationException`
  maps the codes to 404, 409, 400 and 429. The writer refuses `tasselli.`
  types and `tasselli:` scopes and `Grant` refuses the publisher app
  `tasselli`; Tasselli's own notices never spend the publish budget, which is
  per publisher app. Notification keys refuse unpaired surrogates.
- Add the notification dispatcher in `Tasselli.Infrastructure.Notifications`:
  `AddTasselliNotificationDispatcher<TContext>()` with
  `NotificationDispatcherOptions`, one pass per router database on
  `TenantDatabasePasses` and a work hint on delivery rows. Realtime notices are
  claimed with one guarded statement each and sent at most once through the
  new `IInboxRealtimeChannel` port as an `InboxNotice` whose only client value
  is a random `V`. Mail fan-out leases one delivery, expands pages of 200
  outside any transaction, skips Off and digest-off subjects, renews the lease
  per batch of 50 and enqueues with `tn:` deduplication keys, so a lost lease
  never mails anyone twice as long as the outbox markers are mapped (without
  them the enqueue throws); after 6 attempts, or a cursor that never ends, it
  is Failed and the address snapshot and cursor are cleared. Digest
  recipients are mailed by the digest, not by the fan-out.
  `AddTasselliNotificationWorkHint<TOtherContext>()` and the public
  `NotificationWorkHintForwarder` hint a database whose context is of
  another type. Retention purges expired notifications, finished
  realtime rows, digests, unsubscribe targets and read rows under a watermark.
  `NotificationMailTemplates.Packaged` ships `tasselli.notification` in en
  and it. Mail deliveries of a subject audience store the subject in their
  cursor.
- Add the notification digest to the dispatcher: Daily and Weekly recipients
  get one mail per period at their digest hour (and ISO weekday) in the time
  zone the directory returns, with daylight saving gaps moved to the next
  valid minute and repeated times taking the first. A fan-out page inserts
  missing digest rows in a short transaction, each batch of up to 50 under
  one savepoint and one savepoint per row after a conflict, then
  attaches its digest recipients in ascending subject key order with a
  guarded `item_count` update that succeeds only while the digest is Pending;
  a claimed or finished period rolls over to the next one, and after three
  periods the item is mailed at once. A due digest is claimed before its
  items are read, drops read and expired items, keeps those
  `VisibleItemsAsync` allows and is sent once with the new
  `NotificationMailTemplates.DigestKey` template
  (`tasselli.notification-digest`, en and it, at most 50 items and the count
  of the rest) and a `td:` deduplication key; the digest and its recipient
  rows end in one transaction. `notification_digests` gains the nullable
  `SubjectAuthority` and `SubjectUserId` columns, which the send passes to
  the ports and the end of the digest clears; 0.31.0 has no notification
  tables, but a development database created from a 0.32 pre-release needs
  the two columns added.
- Add one-click unsubscribe (RFC 8058) for notification mail: mail of a type
  that is not mandatory, immediate or digest, carries `List-Unsubscribe` and
  `List-Unsubscribe-Post` with an https URL of `PublicUnsubscribeOrigin` (or
  `PublicOrigin`), the new `UnsubscribePath` (default
  `/notifications/unsubscribe/`) and a token; mandatory mail carries neither.
  `MapTasselliNotificationUnsubscribe(pattern, rateLimitPolicy)` in
  `Tasselli.Notifications.AspNetCore` maps an anonymous, rate limited route
  without antiforgery: a POST of `application/x-www-form-urlencoded` or
  `multipart/form-data` of at most 8 KiB with `List-Unsubscribe=One-Click`
  turns the target off and every POST answers the same empty 200; a GET
  changes nothing and answers 303 to the new `NotificationOptions.PreferencesUrl`
  or 404. The token is `u1.` + base64url of the key id, store index, target id
  and issue time + `.` + base64url of its HMAC-SHA256, signed by the first of
  the new `NotificationOptions.UnsubscribeKeys` and verified by all of them;
  it works for `UnsubscribeTokenLifetime` (180 days, 7 to 365). A type token
  sets that type's mail to Off in the scope and a digest token turns the
  scope's digest switch off, each ignored when the subject changed that
  choice after the token was issued. Target rows are written once per batch
  and extended about every 30 days, so a link outlives the notification
  retention. Start fails without a key, and the dispatcher without an
  unsubscribe origin, when a type that is not mandatory allows mail. New
  `INotificationUnsubscriber`, `NotificationUnsubscribeKey` and
  `NotificationUnsubscribeOutcome` in `Tasselli.Application.Notifications`.
  The path holds the token: redact it in proxy and hosting logs. A digest
  whose switch is off at its send is now Skipped, so an unsubscribe also stops
  the pending digest. Subject erasure deletes the unsubscribe targets before
  the other notification rows.
- Add the notification hub to `Tasselli.Notifications.AspNetCore`:
  `AddTasselliNotificationHub`, `MapTasselliNotificationHub(route, policy)`
  and `TasselliNotificationHub` with `Watch(scope)`, one call per 2 seconds,
  joining the subject, account-scope and reader groups named by the new
  `InboxRealtimeGroups`; refusals reach the client as
  `HubException: Notifications.Denied` or `Notifications.Unavailable`.
- `AddTasselliNotificationHub` registers the `IInboxRealtimeChannel` the
  notification dispatcher sends through, unless the host registered its own
  first, or replaces it with `AddSingleton`: `inbox` with `{ v }` to the hub
  group `Watch` joins for the notification's scope and
  audience, so dispatched notices reach the watchers of that scope only.
- Add Tasselli's security notifications: `AddTasselliSecurityNotifications()`
  in `Tasselli.Infrastructure.Notifications`, with `SecurityNotificationTypes`
  and `SecurityNotificationOptions` in `Tasselli.Application.Notifications`.
  An `IPostLoginHook` and `ISecurityEventObserver` publish eleven types to the
  subject in `tasselli:account`: signed-in (in-app only unless
  `SignedInMail`), password changed, reset and reset issued, factor added and
  removed, recovery codes regenerated, factors reset and login provider
  unlinked (mandatory, in-app and mail unless `Mail` is false), and, with
  `ImpersonationNotices`, impersonation started and ended (opt-in, in-app,
  mutable; their preference is stored once in the account store and the
  preference list shows them in every scope). Texts come from a packaged
  catalog of app `tasselli` in en and it, read with a null tenant and
  overridable in the operator's base catalog. Each notice runs on its own
  token within `PublishTimeout` (2 seconds) and failures are counted on
  `tasselli.notifications.security.failed`; replayed hooks and events are
  duplicates. The mail delivery keeps the directory address read at publish
  as its snapshot, and a notice published without an address is not mailed.
  At most 64 publications are pending at once; a notice beyond that is
  dropped and counted. Security texts wait at most 250 ms (or a quarter of
  `PublishTimeout`) for the catalog source; the start check waits up to
  `CatalogTimeout` so it validates the operator's override.
  A `DefaultLocale` other than en or it makes start fail unless the operator
  supplies every security key in that locale's base catalog. No
  authentication flow changes.
- Behavior change for audit export with `protected=true`: it now meets the
  reveal floor. The enforced step-up (`IAssuranceVerifiedFeature`) must be at
  least `MultiFactor` within 15 minutes, or the export answers 403
  `Audit.ProtectedExportStepUpTooWeak`; an impersonation session is refused
  with 409 `Impersonation.ActorRefused` (action `tasselli.audit-export`) even
  when the routes allow impersonation. Exports without `protected` keep the
  host's step-up. Protected exports are off until the host names a rate
  limiting policy in the new `ProtectedExportRateLimitPolicy`: without it,
  `protected=true` answers 403 `Audit.ProtectedExportUnavailable` and plain
  exports run as before, so a host that only exports plain chains changes
  nothing. Once named, the policy runs on every export, so to limit
  protected exports only, limit every export that carries the `protected`
  parameter (`Request.Query.ContainsKey("protected")`): the route parses its
  value ignoring case. A host whose `RequireStepUp` asks for less than
  `MultiFactor` within 15 minutes can no longer export protected values until
  it raises it, which also raises plain exports.
- Add the notification stage of the subject erasure:
  `AddTasselliNotificationErasure()` and `SubjectErasureStage.Notifications`
  (150), which runs after the first mail pass and again after the identity
  stage in every database the router lists, the account database included. Notifications addressed to the
  subject are deleted with everything that hangs from them; notifications it
  wrote or that mention it are kept with the author cleared, `MailAddresses`
  and `PreviewTexts` replaced in titles and texts, the link kept and the
  parameters emptied (so are
  `tasselli:account` notifications whose source key names the subject as
  impersonating staff, by its account key or the SHA-256 of an `ActorKeys`
  value, which is replaced with a random token); delivery address
  snapshots equal to one of `MailAddresses` are cleared; its reads, read
  marks, preferences, digest settings, digests, recipient rows and
  unsubscribe targets are deleted. The report holds one
  `notifications:<index>` entry per database, and a failing database leaves
  the run `Incomplete` for a rerun with the same `ErasureId`.
- Document notifications on a database per tenant: the host router, an
  account database of another context type, the store guard (a context the
  router cannot place and the account scope on a tenant database are refused),
  and the merged cursor across databases.
- Add stable audit field keys and display hints: `Field(property, key, hint)`
  on `IsAuditedRecord` names a field with a key instead of its property path,
  and `AuditFieldHint` (`Text`, `Number`, `Decimal`, `Boolean`, `Date`,
  `DateTime`, `Enum<T>`, `Reference`) tells readers how to show it.
  `AuditFieldChange` gains `Format`, `OldLabel`, `NewLabel` and
  `ReferenceType`. An entry with a hinted field is written as payload format 2
  (`PayloadVersion` 2; `format`, `ref`, `oldLabel`, `newLabel`); all other
  entries stay format 1, byte for byte, and existing chains verify unchanged.
  Adopting a key on a field that has entries changes its name and splits its
  history. `AuditModelSnapshot.Describe(model)` returns the audited keys,
  captures, hints and enum labels as text for a snapshot test.
- Add partition scopes, the database guard and per-company capture to the
  audit trail. `IAuditScope.BeginPartition(partition, authority)` (a default
  member that throws `NotSupportedException`) sends every entry of a flow to
  one partition; `AuditScopeState` gains `Partition` and `PartitionAuthority`,
  `Begin` keeps them, and the partition authority is the entry's `Authority`
  when no other is given. Under it the resolver may only answer `default` or
  that partition, a company-column change still fails with
  `Audit.PartitionChanged`, and a `User` actor with a context of another
  partition is refused. `AuditPartitions.Company` and `TryParse` build and read
  `s{Index}.c-{companyKey}[.{retentionClass}]`. With an `ITenantDatabaseRouter`
  other than the built-in single one, or any router once
  `AuditPartitionOptions.PrefixedPartitionsOnly` is set, every write must use
  that grammar and name the database the context is connected to, else
  `Audit.InvalidPartition` and nothing is added; unprefixed partitions,
  `default` included, are refused from the first deploy, with no setting that
  admits them. Single-database hosts (no router, or the built-in one without
  that opt-in) keep their unprefixed partitions and run no database guard, but
  refuse a company partition of another index and a prefixed partition outside
  the company grammar. Upgrade note: the tenant sealer treats a pre-0.32
  chain named like `s<n>.x` (prefixed, outside the company grammar) as foreign
  and never seals it. A partition name cannot be changed (the chain id is
  hashed into every entry): export such a chain on 0.32, stop writing to it and
  write new entries to company partitions before adopting the tenant sealer.
  `IAuditCapturePolicy` decides per partition and entity type whether an entry
  is written (skips counted on `tasselli.audit.capture_skipped`);
  `AddTasselliChainCapturePolicy()` registers `ChainAuditCapturePolicy`, which
  follows the `tasselli.audit-capture` switch entries `IAuditCaptureSwitch`
  writes into the company's chain (a switch needs an authority; rows that are
  unreadable, dated ahead, altered, or "off" without bookkeeping are ignored
  and counted on `tasselli.audit.capture_switches_ignored`; only "on" answers
  are cached). `Tasselli.Auditing.EntityFrameworkCore` and `Tasselli.Infrastructure`
  now reference `Tasselli.Tenancy.EntityFrameworkCore`.
- Add `AddTasselliAuditTenantSealer<TContext>()` and `AuditTenantSealer`,
  which seal the audit chains of every database of an `ITenantDatabaseRouter`
  through its `Sealer` role, with per-database maintenance and a work hint on
  `TContext`. A chain whose `s{Index}.` prefix names another database is not
  sealed and is counted on `tasselli.audit.foreign_chains`. Unprefixed legacy
  chains such as `Records:default` are sealed, then closed with an anchored
  final checkpoint once quiet for `OrphanAge`; a closed chain gets no further
  seal (`tasselli.audit.closed_chain_pending`) and the `tasselli:closed` lease
  owner is reserved. The host must set `PrefixedPartitionsOnly` to state that
  no node writes unprefixed partitions any more. The new default interface
  method `IAuditCheckpointAnchor.AnchorAsync(checkpoint, databaseIndex, ...)`
  receives the database index of a legacy chain's final checkpoint. `EfRecordsChainSource` gains a
  constructor that opens contexts through a delegate, and checkpoint refusals
  are kept per database and chain. No schema or hash change: existing chains
  verify unchanged.
- Audit export and verify reach tenant databases. `AddTasselliAuditExport`
  registers `IAuditChainSources` (in `Tasselli.Auditing`): wherever the writer
  requires prefixed partitions (a host `ITenantDatabaseRouter`, or any router
  with `PrefixedPartitionsOnly` on the new public options type
  `AuditPartitionOptions` in `Tasselli.Auditing.EntityFrameworkCore`, also set
  by `AuditTenantSealerOptions.PrefixedPartitionsOnly`), a Records chain is read
  through the router from the database its `s{Index}.` partition prefix names,
  opened as the application principal, so no `IDbContextFactory<TContext>` is
  needed, and the Records `IAuditChainSource` of `AddTasselliAuditTrail` now
  resolves without one. The host refuses to start with the opt-in and no
  router. Elsewhere (no router, or the built-in one without the opt-in) the
  registered sources answer, as before, except that a company partition naming
  an index other than 0 answers 404 rather than being read from the one
  database.
  An unprefixed legacy chain is reached only by naming the database:
  `IAuditChainSources.ForDatabaseAsync`, `AuditExportRequest.Database` or the
  `ExportAsync(output, TenantDatabase, request)` extension, and on the routes the
  admin-only `database` query parameter, which needs the new optional
  `AuditExportRouteOptions.LegacyChainPermission` in addition to the export or
  verify permission. `AuditExporter` gains an optional `IAuditChainSources`
  constructor parameter, which changes its binary signature: recompile code
  that constructs `AuditExporter`. The access inspection recorder also accepts
  `Audit.Revealed`, `Audit.Viewed` and `Audit.Retired` (new `AuditInspection`
  constants); no hashed content changes and nothing to migrate.
- A legacy chain reach records the database it read: `AuditInspection.Database`
  and `AccessInspectionDetails.Database` (committed into the inspection digest
  and the event JSON only when set, stored as `{chainId}@{index}` in the
  existing chain column, no migration), and a `database` label in the export
  manifest. An inspection row written by hand before 0.32 whose chain column
  ends in `@<digits>` after a valid chain id now reads as naming a database. Inspections and bundles without a database are byte-identical to
  before. An inspection with a database adds it to the hashed digest, so the
  0.31 tool reports an access chain bundle that holds one as BROKEN
  (`ContentMismatch`): verify such bundles with the 0.32 tool, and do not roll
  back to 0.31, or run 0.31 and 0.32 access sealers side by side, after the
  first legacy chain reach. The inspection recorder now refuses a chain id that does not parse
  with `Audit.InvalidPartition`.
- Add the audit read API. `AuditPayload.Read` parses stored payloads of
  formats 1 and 2 without Protected or Excluded values. `IAuditEntryReader`,
  `AuditEntryQuery`, `AuditEntryView`, `AuditEntryPage`, `AuditEntryOrder`,
  `IAuditReadAccess` and `AuditReader` (in `Tasselli.Auditing`) page one
  partition's Records chain newest first by recorded time or by seal sequence,
  with an opaque cursor bound to its query, an entity type or `app.` prefix,
  entity key, action and time range; `AddTasselliAuditEntryReader<TContext>()`
  registers the EF reader, which follows the export rule for tenant databases.
  `MapTasselliAuditEntries` (in `Tasselli.Auditing.AspNetCore`) maps
  `GET {prefix}/records/entries`, `/{id}` and their `/reveal` forms behind
  `ReadPermission`, `IAuditReadAccess` (null answers 404) and
  `ReadRateLimitPolicy`; reveals add `RevealPermission`, `MayReveal`, a fresh
  step-up of at least `MultiFactor` within `RevealMaximumAge` (5 minutes by
  default, at most 15, checked at mapping and per request),
  `RevealRateLimitPolicy`, refuse impersonation, serve at most 20 entries and
  record `Audit.Revealed` before the body (503 when that fails).
  `RecordViews` (off by default) records `Audit.Viewed`. Migration:
  `audit_entries` gains the index `(ChainId, EntityType, EntityKey,
  RecordedUtcTicks, Id)` and `(ChainId, RecordedUtcTicks)` becomes
  `(ChainId, RecordedUtcTicks, Id)`; `Format` of
  `authentication_audit_inspection` widens from 16 to 80 characters. No hashed
  content changes.
- Add audit retention by checkpoint. `AddTasselliAuditRetention` and
  `AuditRetention` retire the positions of a Records chain up to a signed
  checkpoint older than the retention period of the chain's class
  (`AuditRetentionOptions.Classes`, `""` for partitions without one, `r2` for
  `s12.c-acme.r2`). A run finishes an interrupted retirement first, verifies
  the range, records `Audit.Retired` in the access chain, waits up to
  `AttestationTimeout` for the access sealer's seal of that event and takes its
  seal time as `RetiredUtcTicks`, signs the retirement with a separate retention
  key (`AuditRetentionOptions.Signing`, own `retirement` encoding, never a
  checkpoint key), stores it in the new `audit_retirements` table
  (`ApplyTasselliAuditRetirements`, unique per chain and sequence; consumers
  generate a migration), anchors it with the new default member
  `IAuditCheckpointAnchor.AnchorRetirementAsync`, and deletes the retired rows
  in idempotent batches. A run whose seal time is earlier than the checkpoint
  plus the class's minimum retention, or that times out, is refused and counted
  on `tasselli.audit.retirements_refused`. A run stops below the latest capture
  switch of every pattern not dated more than two minutes ahead (and any switch
  within two minutes before it or dated later), so a
  retired switch never turns capture back on; recording the same switch again
  lets retention pass it. The retention host registers only the
  access chain's source and recorder (new `AddTasselliAccessChainRecorder`) and
  refuses to start without them, without a retention principal, with a
  checkpoint signer or any sealer in the same container, or with a retention
  key that shares a key id or public key with a known checkpoint key. The
  verifier starts a retired chain
  from the signed origin (new default members `IAuditChainSource.ReadOriginAsync`,
  `FindSealAsync` and `CountSealedAsync`), reports `RetirementInvalid` and
  `RetirementUnattested`, and states `RetiredThrough`, `RetirementPending` and
  `AnchorsRetired`; `AuditVerificationKeys` gains `RetentionKeys` and
  `MinimumRetention`, `AuditExportOptions` the same two settings, and the verify
  route uses them with the access chain. Exports of a retired chain write the
  retirement as the manifest's `origin`; in a bundle only a time-stamped anchor
  receipt, read by a host `IAuditReceiptTime`, attests the retirement time.
  `tasselli-audit verify` takes `--retention-keys` and `--minimum-retention
  <class>=<days>d` and refuses a bundle with an origin without them. The 0.31
  tool ignores `origin` and reports such a bundle valid as a partial export
  whenever the kept entries are intact, without checking the retirement: verify retired bundles with the 0.32 tool.
  The documented grants gain the retention principal, `SELECT` on
  `audit_retirements` for the application and the sealer, and the missing
  sealer `SELECT` on `authentication_audit_inspection`; the PostgreSQL script
  now runs in the tests. `AuditInspection.EventId`, for retention only, names
  the recorded `Audit.Retired` event. Existing chains and hashes are unchanged.
  A VALID verification covers only `[FromSequence, to]`: a verdict on a retired
  chain needs `RetiredThrough` with its time attested, by a time-stamped receipt
  or by verifying from the database. A bundle's retirement checks catch a
  changed origin, not a removed one: the manifest is not signed, so a bundle
  without `origin` verifies as a partial export from its `FromSequence`.

### Upgrade to 0.32.0

- Native clients that complete a factor enrollment with a primary step-up proof
  must store the `accessToken` and `refreshToken` of that response; the tokens
  they held stop working. Clients that send no proof see no change.
- Hosts that run the hub in more than one process register a distributed
  `ISessionEndChannel`: `LocalSessionEndChannel` closes connections only in its
  own process. Set `RequireDistributedChannel` to fail the start without one.
- Audit export and verify routes, and any host step-up convention in front of
  them, use `RequireTasselliAssurance`: assurance metadata of the host's own
  type now fails every request.
- Generate and apply the audit migrations before deploying: the new
  `audit_entries` indexes, the wider `Format` of
  `authentication_audit_inspection` and, for hosts that map
  `ApplyTasselliAuditRetirements`, the `audit_retirements` table. Apply the
  identity migration before mapping the reveal routes or turning on
  `RecordViews`.
- Apply the new grants: `SELECT` on `audit_retirements` for the application and
  sealer principals, the retention principal when retiring, and `SELECT` on
  `authentication_audit_inspection` for the sealer principal.
- Hosts with a database per tenant work in this order. First, on 0.32.0 and
  before registering a router of their own or setting `PrefixedPartitionsOnly`,
  export every prefixed partition outside the company grammar (such as
  `s1.legacy`): afterwards export and verify cannot reach it and the tenant
  sealer never seals it, so stop writing to it. Then, in one deploy, because
  each part breaks the host without the others: register an
  `ITenantDatabaseRouter` whose `AllAsync` lists every tenant database and the
  `AccountDatabase` and whose `ForIndexAsync` answers each listed index, or the
  host refuses to start; move every partition to `s{Index}.c-{company}`, since
  a write to `default` or any other unprefixed partition now fails with
  `Audit.InvalidPartition` and rolls back its business change; replace
  `AddTasselliAuditSealer` with `AddTasselliAuditTenantSealer`
  (`AddTasselliAuditSealer` refuses to start next to a host router) and set
  `PrefixedPartitionsOnly`, through `AuditPartitionOptions` also on every node
  that reads the change log or exports without sealing. The tenant sealer then
  seals and closes the old unprefixed chains once they have been quiet for
  `OrphanAge`; entries written to one after it closed are never sealed, and the
  `database` parameter reaches them. Add the retention host, its keys and its
  principal last, after the chains verify on 0.32.0.
- Single-database hosts that write audit records to a partition named
  `s{digits}.x` outside the company grammar write new records to an unprefixed
  partition or to `s0.c-{companyKey}` in the same deploy: such writes now fail.
  The old chain keeps its name and stays readable, exportable and verifiable.
- Hosts that export protected values name `ProtectedExportRateLimitPolicy` and
  make the export step-up at least `MultiFactor` within 15 minutes; until then
  `protected=true` answers 403. Plain exports need nothing.
- Verify bundles of retired chains, and access chain bundles that hold a
  legacy chain inspection, with the 0.32 `tasselli-audit` tool: the 0.31 tool
  ignores `origin` and reports a partially retired bundle valid whenever the
  kept entries are intact, without checking the retirement, and reports an
  access chain bundle with a legacy chain inspection as BROKEN. After the
  first legacy chain reach, do not roll back to 0.31 or run 0.31 and 0.32
  access sealers side by side.
- Hosts that adopt notifications map the notification tables and generate the
  migration in every database that holds notifications
  (`docs/content/notifications.md`, "Go live"). A development database created
  from a 0.32 pre-release also needs the two new `notification_digests`
  columns.
- A custom `IAuditScope` throws `NotSupportedException` from `BeginPartition`
  until it implements it, and a third-party `IInteractiveSessionStore` keeps
  the previous enrollment behavior until it implements
  `RaiseSessionAssuranceAsync`.

## 0.31.0 (2026-12-02)

- Breaking: `OidcProvider.Scopes` defaults to `openid email profile` for the
  Google and Microsoft profiles. Both send the `name` claim only with
  `profile`, and Google sends `picture` only with it (Microsoft sends none);
  with the previous `openid email` default `OidcExternalIdentity.DisplayName`
  was always null for them, and `PictureUrl` for Google.
  Apple keeps `openid email`: it has no `profile` scope, and its name arrives
  only in the unsigned first-login `user` form field, which Tasselli ignores. An
  explicit `Scopes` still replaces the default exactly. The default follows the
  profile passed to the constructor; a later `with { Profile = ... }` keeps the
  earlier default. After the upgrade the Google and Microsoft consent screens
  of web login, linking and reauthentication also ask for the basic profile. To
  keep the previous request, set `Scopes = ["openid", "email"]` on those
  providers. Native SDK consent is configured separately and does not change.

## 0.30.0 (2026-12-01)

- Add subject-bound email confirmation links and grouped six-character codes
  (numeric or uppercase alphanumeric). Hosts can map the session-protected
  request and redemption routes with `MapTasselliEmailConfirmation`. Code mode
  requires a dedicated key, limits guesses, and replaces the previous challenge
  on resend. Concurrent requests leave one confirmation outstanding, and a link
  of another account answers `Invalid` whether it is active, expired or spent.
- Add the default member `IOneTimeIntentStore.ReplaceForSubjectAsync`, which
  adds an intent and deletes the one the previous replacement for the same
  subject and purpose added, in one transaction. Email confirmation needs it; a
  third-party store throws `NotSupportedException` until it implements it. The
  EF store implements it without a schema change through one consumed slot row
  per subject and purpose family in `one_time_intents`, reached only by primary
  key, so on PostgreSQL and SQL Server replacements of different subjects never
  wait for each other. Without a retrying execution strategy a replacement
  retries a provider error, such as a SQL Server deadlock with a same-subject
  revocation, up to three times. The slot is purged with the latest confirmation
  and counted by the subject erasure.
- Fix the action limiter on SQL Server: a deadlock victim's insert error is no
  longer masked by the failed rollback to its savepoint, so a retrying
  execution strategy retries it.
- Verification: the PostgreSQL integration suites run against a live SQL
  Server 2022 locally (116 of 116). `TASSELLI_TEST_SQLSERVER` names a
  disposable server, the build command `sqlserver` runs the same
  `Category=Postgres` tests on it, and a `sqlserver` CI job does so with the
  official SQL Server 2022 container on the triggers of the `postgres` job;
  that job has not run in CI yet. The PostgreSQL and SQL Server commands now
  fail when the test filter selects nothing. See the capability status for the
  verified scope.
- Add session listing: `GET /auth/session/browser/sessions` and
  `/auth/session/native/sessions` return `{ sessions: [...] }`, the
  authenticated subject's live sessions in this application (not revoked,
  within the idle and the absolute lifetime, on the account's current
  versions), the caller's own first with `current: true`, then newest first, at
  most 100. Each entry carries `id`, `profile`, `clientId`, `createdAt`,
  `lastRefreshedAt`, `absoluteExpiresAt`, `refreshExpiresAt`, `persistent`,
  `impersonation` and `loginInformation` (user agent, device name and client
  version only; never the IP address or location). A restricted session answers
  403 `Authentication.SessionRestricted`; inside an impersonation it answers 409
  `Impersonation.ActorRefused` with the new action
  `ImpersonationActions.SessionListing` (`tasselli.session-listing`). No step-up
  is asked; revoking a listed session still applies `SessionRevocationPolicy`.
- API: `InteractiveSessionService.ListSessionsAsync`,
  `InteractiveSessionService.MaximumListedSessions`, `SessionListEntry` and
  `IInteractiveSessionStore.ListSessionsAsync`. The EF store implements it with
  no schema change; another store must implement it to serve the route, as the
  default interface implementation throws `NotSupportedException`.
- Fix session revocation past `SessionRevocationPolicy.MaximumAuthenticationAge`:
  `revoke/{sessionId}`, `revoke-others` and `revoke-all` could only be passed
  with a new sign-in, because they redeemed no step-up proof. Past the sign-in
  age a client now sends one fresh step-up proof per revocation in the
  `X-Tasselli-Step-Up` header. The proof comes from the identity step-up routes
  and is redeemed by the route itself (no `AcceptTasselliStepUp` on it), once,
  bound to the session, after the CSRF check. It must meet both the step-up
  policy and the revocation policy's assurance and age, and it is spent even
  when the revocation is then refused. An elevation window is still never
  accepted for revocation. Without a recent sign-in or a proof the answer is
  still 401 `Authentication.StepUpRequired`; a bad proof answers 400
  `Authentication.InvalidProof`, and a proof redeemed concurrently by another
  request answers 409 `Authentication.Conflict`. API: `RevokeAsync` and
  `RevokeOtherSessionsAsync` overloads that take the redeemed
  `VerifiedAuthentication`.
- Add login through Tasselli for runtime external providers:
  `AddTasselliIdentityExternalLogin()` registers
  `TasselliExternalLoginCompletion` as `IExternalLoginCompletion` unless the
  host registered one, and the callback `/auth/external/callback` then ends in
  the same login continuation, `ILoginProviderLinks` resolution, blocked
  account and second-factor handling, registration handle and
  `POST /login/browser/oidc/complete` finish as a fixed provider, for any OIDC
  or OAuth2 driver. Link and Reauthenticate contexts stay product-owned and
  answer `Authentication.ExternalRejected`. A product completion delegates
  Login contexts with `TasselliExternalLogin.AuthorizeLogin` and
  `TasselliExternalLogin.CompleteLoginAsync`.
- API: `ExternalAccountNamespace` (protocol, driver, tenant, provider, client
  namespace) and its `LinkProviderId`, and
  `OidcExternalIdentity.ExternalAccount`. A runtime identity reaches
  `ILoginProviderLinks` with `ProviderId` set to `LinkProviderId`
  (`external.` and a SHA-256), so links keyed by provider id, issuer and
  subject separate tenants and client namespaces and never collide with a
  fixed provider id; rotation keeps them. Never link by email.
- Add `EfOidcLoginIntentStore` (`IOidcLoginIntentStore`) and
  `EfExternalLoginIntentStore` (`IExternalLoginIntentStore`) with
  `AddTasselliOidcLoginIntentStore<TContext>()` and
  `AddTasselliExternalLoginIntentStore<TContext>()`: exact ordinal match of
  the provider binding and browser binding, then one conditional `UPDATE`, so
  a consumed or expired intent is never returned twice, also under
  concurrency; `PurgeAsync` deletes expired rows.
- Add `ConfigurationOidcClientSecretSource` and
  `ConfigurationExternalProviderSecretSource` with
  `AddTasselliOidcClientSecrets(section)` and
  `AddTasselliExternalProviderSecrets(section)`: secrets per fixed provider id,
  or per exact tenant, provider, client namespace and revision with no
  fallback; a missing, blank or ambiguous secret fails closed and no secret
  reaches an error, log or `ToString`. Apple still needs a product source that
  signs its client-secret JWT.
- Schema: two new tables for hosts that map them,
  `authentication_oidc_login_intents` (`OidcLoginIntentConfiguration`) and
  `authentication_external_login_intents`
  (`ExternalLoginIntentConfiguration`). Generate a migration with the host's
  own EF tooling; it holds only the two `CreateTable` operations and their
  indexes. No existing table changes.
- Breaking: subject erasure now covers the OIDC and runtime provider login
  intents, which hold the subject of a Reauthenticate context, and reports
  `authentication_oidc_login_intents` and `authentication_external_login_intents`.
  Every host that uses fixed OIDC login or runtime provider login together with
  `AddTasselliIdentityErasure` registers an `IOidcLoginIntentStore` or
  `IExternalLoginIntentStore` that Tasselli did not provide before, so after the
  upgrade each erasure ends `Incomplete`, with those tables `Failed` and
  `Erasure.StoreUnreachable`, as for one-time intents: Tasselli cannot erase rows
  in a store it does not reach, and it cannot tell whether a product store holds
  them. To complete erasures again:
  1. Apply `OidcLoginIntentConfiguration` (fixed providers) and
     `ExternalLoginIntentConfiguration` (runtime providers) in the context passed
     to `AddTasselliIdentityErasure<TContext>`.
  2. Replace the product store registration with
     `AddTasselliOidcLoginIntentStore<TContext>()` and
     `AddTasselliExternalLoginIntentStore<TContext>()` over that context, before
     any other registration of the port.
  3. Generate and apply the migration with the host's EF tooling.
  4. Deploy, and drain the old store: intents live 5 minutes, so logins started
     before the switch fail once and restart. Then remove the old table.
  A host that keeps its own store gets `Incomplete` on every run, retries
  included, because the table stays `StoreUnreachable` while that store is
  registered: it erases that store's rows for the subject by hand and records
  that it did.
- Add `IExternalAccountAdmission`: right before Tasselli issues the session of a
  runtime provider login (finish route and second factor) and when a
  registration handle is redeemed, it checks that the provider is still
  configured and enabled under the same driver, protocol and client namespace.
  Otherwise the finish and second-factor routes answer 403
  `Authentication.MethodUnavailable` and the continuation ends, and
  `TasselliOidcRegistration.RedeemAsync` throws
  `StrongAuthenticationException` with that code (the product route chooses
  the status, 403 recommended). A product `ILoginContinuationStore` must
  round-trip `OidcExternalIdentity.ExternalAccount`, or the recheck is skipped. `AddTasselliExternalProviders` registers the default over
  `IExternalProviderSource`; a host registers its own first to change the rule.

## 0.29.1 (2026-11-27)

- Fix one-time token parsing: a token whose selector or secret ends in a
  non-canonical base64url character no longer throws `FormatException` from
  `OneTimeIntentService.TryParse`. Password reset completion and email-link
  login completion answered 500 for such a link; they now answer the same 400
  `Authentication.InvalidProof` as an unknown token, and a valid link stays
  redeemable. `ConsumeAsync`, `IsWellFormed`, the OIDC registration handle and
  the login continuation token are covered by the same change. No state
  changed and no secret was exposed by the 500.
- Fix product routes that call `OneTimeIntentService.ConsumeAsync` or
  `IsWellFormed` directly: they no longer need to catch `FormatException`; both
  return `Invalid` or false for any input.

## 0.29.0 (2026-11-26)

- Rename: the product is now Tasselli, a product by fabricators. Every package,
  namespace, type, extension method, tool, wire name and telemetry name that
  carried `Fabricators` or `Foundation` now carries `Tasselli`. The new wire
  names apply at once, with no period that accepts both. Unbranded names stay:
  routes such as `/auth/identity`, error codes, `X-Api-Key`, `X-Bff-Secret`,
  `X-Session-CSRF` and the database tables. The rename changes no table or
  column; the one schema change of 0.29.0 is the one-time intent index (see
  Schema).
- Packages: `Fabricators.<Name>` is now `Tasselli.<Name>` for every library and
  tool. Update `PackageReference`, `using` and `packageSourceMapping` patterns
  (`Tasselli.*`). The tools are `Tasselli.Authoring.Tool`
  (`tasselli-source-check`), `Tasselli.Documentation.Tool` (`tasselli-docs`)
  and `Tasselli.Detection.Drill.Tool` (`tasselli-drill`, key variable
  `TASSELLI_DRILL_KEY`); the developer MCP sample is `tasselli-mcp`. The
  authoring package imports `buildTransitive/Tasselli.Authoring.props` and
  `tasselli.globalconfig`. Source check ids are `TAS0001` and `TAS0002`.
- Distribution: stable Tasselli packages are published to nuget.org through
  Trusted Publishing, with symbols where available. GitHub Packages also
  carries stable packages and remains the source for prereleases.
- API: `AddFoundation*`, `UseFoundation*`, `MapFoundation*`, `ApplyFoundation*`,
  `RequireFoundation*`, `AcceptFoundationStepUp`, `StampFoundationTimingPhase`,
  `WithFoundationDenials`, `AddFabricators*`, `UseFabricators*` and
  `MapFabricators*` are now `AddTasselli*`, `UseTasselli*`, `MapTasselli*` and
  so on. Types `Foundation<Name>` and `IFoundation<Name>` are now
  `Tasselli<Name>` and `ITasselli<Name>`; `FabricatorsClaimTypes` is now
  `TasselliClaimTypes`.
- Remove the aliases `AddFabricatorsOpenApi`, `MapFabricatorsOpenApi` and
  `AddFabricatorsObservability`; call `AddTasselliOpenApi`, `MapTasselliOpenApi`
  and `AddTasselliObservability`. The permission-gated
  `UseFoundationRequestDiagnostics` is now `UseTasselliRequestDiagnostics`; the
  policy and Development variant `UseFabricatorsRequestDiagnostics` is now
  `UseTasselliRequestDiagnosticsWithPolicy`.
- Wire: headers `X-Tasselli-Step-Up`, `X-Tasselli-TraceId` and
  `X-Tasselli-Trace-Secret`; User-Agent `Tasselli-Detection/<version>` and
  `Tasselli-ExternalLogin/1.0`; cookie prefixes `__Host-tasselli-`,
  `__Host-tasselli.oidc.` and `__Host-tasselli.external.`; claim types
  `tasselli:*`; session assertion `typ` `tasselli-session+jwt`; the
  `tasselliVersion` member of audit exports and webhook bodies; webhook type
  `tasselli.security.alert`; rule ids `tasselli.alerts.suppressed` and
  `tasselli.drill.cap`; impersonation refusal actions `tasselli.*`. Rule names
  under both `tasselli.` and `fab.` stay reserved.
- Deployment: browser sessions are dropped at deploy because the cookie prefix
  changes, unless the host sets `CookiePrefix` to the old value; `StepUpHeader`
  can be set the same way. Logins in flight at deploy fail once, and tokens that
  carry the old claim types are rejected. One alert dedup window resets. A host
  that maps Tasselli record types into its own context sees the new type names
  in its EF model snapshot; add a migration and keep the snapshot. The
  migration holds the one-time intent index when the context maps
  `OneTimeIntentConfiguration`, and nothing else.
- Schemes and policies: `TasselliSession` and its CORS policies
  `TasselliSession.Browser`, `.Native`, `.Read` and `.Identity`;
  `TasselliCredential` and the rate-limit policy `TasselliCredentials`; the
  policy `TasselliDiagnosticsDisclosure`; external and OIDC schemes
  `tasselli.external*` and `tasselli.oidc.*`.
- Permission: `foundation.diagnostics.read`, owner `foundation`, is now
  `tasselli.diagnostics.read`, owner `tasselli`. Update stored grants.
- Telemetry: meters and activity sources `Tasselli.Authentication`,
  `Tasselli.Auditing`, `Tasselli.Detection`, `Tasselli.Observability` and
  `Tasselli.Mcp`; every `fabricators.*` instrument is now `tasselli.*`, for
  example `tasselli.audit.entries`; log categories `Tasselli.Http`,
  `Tasselli.Detection.Honeypots` and the `Tasselli.*` type categories. Update
  dashboards, alert rules and log level keys.
- Unchanged on purpose: stored format labels and values that predate the
  rename, such as the audit hash prefix, the detection, decoy, escrow and drill
  token labels, secret protection and strong-authentication purposes, one-time
  intent purposes, audit actor keys and the cache key root. Existing data, hash
  chains, escrow files and outstanding links keep working. Secret purposes may
  start with neither `foundation.` nor `tasselli.`.
- Build: the solution is `Tasselli.slnx` and the build project
  `build/Tasselli.Build`. Test variables are `TASSELLI_TEST_POSTGRES`,
  `TASSELLI_TEST_TIMING` and `TASSELLI_TEST_TIMING_RUNS`.
- Schema: `OneTimeIntentConfiguration` adds a non-unique index on
  `one_time_intents (Authority, UserId)` (`IX_one_time_intents_Authority_UserId`),
  used by `RevokeForSubjectAsync` and the subject erasure. Every host that maps
  `OneTimeIntentConfiguration` sees a pending model change: generate a migration
  with its own EF tooling and apply it before deploying 0.29.0. The generated
  migration holds exactly one `CreateIndex` on `one_time_intents`; on a large
  PostgreSQL table, edit it to build the index concurrently. No other table or
  column changes: the Guid user ids, the subject erasure, the account mail
  limits, the slot tags and the password write participant use the existing
  columns.
- Breaking: a user is `AuthenticationSubject(Authority, Guid UserId)`. The user
  id is an immutable Guid, never `Guid.Empty`, and every reference to a user
  goes through it; names, usernames and email addresses are lookup attributes
  only. The account key hashes the lowercase `"D"` text, so it is unchanged for
  a host whose 0.28 user id text was already lowercase `"D"` Guid text; any
  other text gives a new key (the user signs in again and enrolls factors and
  passkeys again; there is no remap tool). `AuthenticationFactorSummary.UserId`
  and `IStrongAuthenticationStore.ReadFactorSummariesAsync(authority, userIds)`
  take Guid.
- Breaking: the authentication state is version 2 (`AuthenticationStateV2` and
  its member records replace the V1 records). `userId` and `actor.userId` are
  lowercase `"D"` Guid text; a client that accepts only version 1 must change.
  The session login, refresh and `me` bodies write `userId` and `actor.userId`
  as lowercase `"D"` text whatever the host's JSON options. The session login
  and impersonation start bodies take `userId` as Guid text (`"D"`, `"N"`,
  `"B"`, `"P"` or `"X"`, any case, no surrounding whitespace) and answer
  `Authentication.InvalidInput` otherwise (401 on the session login route, 400
  on impersonation start). The session assertion `sub` and `act.sub`, the
  `tasselli:user_id` claim and `one_time_intents.UserId` carry the lowercase
  `"D"` text.
- Breaking: a stored row whose user id is not exactly lowercase `"D"` Guid text
  is refused, because revocation cannot reach it: an interactive session sealed
  for it answers 401 `Authentication.InvalidSession` on access and refresh, a
  legacy `RefreshSessions` row is rejected at redemption, and an open
  `one_time_intents` row reads as gone. Sessions of users whose 0.28 id was
  already lowercase `"D"` text keep working. Delete the other legacy session
  and intent rows before upgrading.
- Breaking: legacy token path. `UserIdentity.UserId`, the `IUserSessionStore`
  methods, `RefreshSessionRecord.UserId` and `UserSessionCounter.UserId` are
  Guid, stored as lowercase `"D"` text in the existing columns, so no migration
  is needed for them.
- Breaking: `IDecoyAccountWriter.FormatUserId` is removed; decoy user ids come
  from the registered `IUserIdGenerator` at the planned creation time.
  `DecoyEntry.UserId` and `RawSignal.SubjectUserId` are `Guid?`;
  `DecoyExclusions.UserIds` holds lowercase `"D"` text. A registry entry
  written before 0.29 whose user id is no Guid reads as an account without a
  user id: a planned one is planned again with a new id, a created one should
  be retired before upgrading.
- Identity: `IUserIdGenerator` and `TasselliUserIds` (`New`, `Format`,
  `TryParse`, `Parse`, `Random` version 4 by default, `TimeOrdered` version 7).
  `AddStrongAuthentication` and `AddTasselliDecoys` register
  `TasselliUserIds.Random` unless the host registered its own generator.
  `AuthenticationRules.UserId(Guid)`. The internal OIDC registration subject is
  a fixed Guid in place of the text "pending", so a registration handle issued
  before the upgrade (minutes long) no longer redeems.
- Erasure: `ISubjectEraser` (`AddTasselliSubjectErasure`,
  `AddTasselliIdentityErasure<TContext>`, `AddTasselliMailErasure<TContext>`,
  `AddTasselliDetectionErasure<TContext>`,
  `AddTasselliLegacySessionErasure<TContext>`,
  `AddTasselliSubjectErasureParticipant<T>`) erases or redacts in one call what
  Tasselli stores about a data subject and writes one
  `Authentication.SubjectErased` event. Audit events and chains are kept and
  keep verifying. The report counts per store; a retry with the same
  `ErasureId` finishes an incomplete run without a second event. A decoy is
  never erased: the run answers like a subject with nothing to erase and raises
  the `decoy.erasure.attempt` signal; when the decoy catalog cannot answer, the
  run stays `Incomplete` and touches nothing. Before an erasure the subject
  must be unknown to the account resolver and the principal source. Error codes
  `Erasure.InvalidRequest`, `Erasure.ParticipantFailed`, `Erasure.NotConfirmed`,
  `Erasure.NotLegacy` and `Erasure.StoreUnreachable`; metrics
  `tasselli.erasure.runs`, `tasselli.erasure.gate_failures` and
  `tasselli.erasure.stage_failures`. Tasselli maps no route for it.
  `LegacyTokenUserId` must equal the subject's user id; any other value is
  refused with `Erasure.InvalidRequest`, so an erasure never deletes another
  user's legacy session counter.
- Erasure: optional `ISubjectErasureGate` (`AddTasselliSubjectErasureGate<T>`,
  `SubjectErasureOptions.GateTimeout`) for a product that queues erasure: a run
  goes ahead only after a committed claim bound to the exact subject and
  `ErasureId`, else `Erasure.NotConfirmed`.
- Erasure: `ILegacySubjectEraser` (`AddTasselliLegacySubjectErasure<TContext>`,
  required `ILegacySubjectErasureAuthorizer`) erases, from product migration
  code, the rows a re-enrolled subject left under its pre-0.29 user id text,
  after identity and tenant binding checks and with nothing written when a
  check fails. A canonical Guid text answers `Erasure.NotLegacy`.
- Erasure: the subject's mail is found by the request's exact recipient
  spellings. Unsent rows are deleted; sent and possibly sent rows keep their
  retention with the recipient replaced by `erased@erased.invalid`, payloads
  removed and error texts replaced by `erased:<ErasureId>`; their previews are
  anonymized; the subject is removed from Cc, Bcc and Reply-To of other
  people's queued mail, which is still sent.
- Breaking: `ISecuritySignalEraser.EraseSubjectAsync(subject, actorKeys,
  cancellationToken)` returns `SecuritySignalErasure` and deletes a real
  subject's signals (after redacting the deliveries of their alerts) instead of
  re-sealing them; a decoy subject's signals are still only redacted. It throws
  `Detection.DecoyCheckUnavailable` before any write when the catalog cannot
  confirm the subject.
- Breaking: `IDecoyCatalog` has two new members, `FindAccountFreshAsync` and
  `FindAccountKeyFreshAsync` (`DecoyLookup`); hosts that implement it must add
  them.
- Previews: `MailPreviewOptions.MaskPersonalData` defaults to true. New
  previews show the masked text for model values under personal property names
  (`PersonalNameParts`) and for the item's addresses. Previews written before
  the upgrade stay as stored until they expire. Set it to false for the 0.28
  previews, knowing that an erasure then has to clean them.
- Passwords: reset and email-link mail is limited per account by default.
  `PasswordCredentialOptions.ResetAccountLimits` and
  `TasselliEmailLinkOptions.AccountLimits` (keys `password.reset.account` and
  `email-link.account`) default to 10 per hour and 30 per day, the login-limit
  values, so every login of one account shares one budget. An account with one
  login sees no change; an account with several logins, or a resolver that
  accepts login variants, now gets at most that much mail in all. A full key
  ends the request silently like an unknown login; the HTTP answer is
  unchanged. Counters `tasselli.password_reset.account_limited` and
  `tasselli.email_link.account_limited`. Set `[]` to disable it. A sustained,
  targeted attack that keeps the account key full also throttles the real
  owner until the window ends (reset links the attack triggers still work for
  the owner; email links do not); staff-issued reset has no limit. Avoid a
  small hourly budget such as 3 per hour. Rows go to the existing action limit
  table.
- Passwords (EF store): `IPasswordWriteParticipant<TContext>`, registered with
  `AddTasselliPasswordWriteParticipant<TContext, TParticipant>()`, runs product
  code inside the password write transaction, under the account lock and before
  `SaveChanges`, for every write that stores a hash: `Set`, `Reset`
  (self-service and staff-issued links) and `Import` (an `OnlyIfAbsent` fill
  included), never `Rehash`. It receives a `PasswordWriteNotice`, never the
  hash. A throwing participant, or a participant row that fails at
  `SaveChanges`, rolls back the password, account, audit and product changes
  and gives `StrongAuthenticationException` `Authentication.PasswordWriteRefused`
  (409 through `ClientError` and the identity routes) with the participant
  exception as `InnerException`. A transient failure retried by the execution
  strategy runs the participant again on a new context.
- Passwords: on `/password-reset/*/complete` a refused password write answers
  409 `Authentication.PasswordWriteRefused`, not 400
  `Authentication.InvalidProof`; the link is already spent, so clients ask for
  a new link. `PasswordResetService.CompleteAsync` documents that any exception
  after the link is spent leaves it spent and the password unchanged.
- Breaking: an `IAuthenticationAccountResolver` registered by type or instance
  that overrides only one of `ResolveLoginAsync` and `ResolveSubjectAsync` now
  fails start (`OptionsValidationException` from `AddTasselliPasswords` and
  `AddTasselliIdentityPolicy`) instead of answering 500 on first use.
- Breaking: the `EfStrongAuthenticationStore<TContext>` constructor gains a
  ninth optional parameter `passwordWriteParticipants`; code compiled against
  0.28 that calls it must be rebuilt. `StrongAuthenticationException` gains a
  `(string code, Exception? innerException)` constructor.
- Identity: `TasselliIdentityOptions.AdmissionReads` (default `PerRequest`).
  `Always` reads `IAuthenticationFactsSource.GetPrincipalAsync` again at every
  session admission and every `TasselliAuthenticationPolicy` check, so a
  subject the product disables mid-request is denied at the next check.
  Registering the evaluator as transient is not supported.
- Sessions: `SessionRestrictionPolicy.Policy`. A product restriction can carry
  the session policy of the restricted principal; it may only tighten the
  options policy, field by field, and a looser or invalid one denies admission.
  It is resolved on every request and refresh, never stored, and applies to
  impersonation sessions of the restricted subject. No schema or wire change.
- Factors: opt-in Recovery-level factor replacement.
  `TasselliIdentityOptions.AllowRecoveryFactorReplacement` and
  `MfaPolicy.AllowRecoveryFactorReplacement` (default false, effective only
  while `AllowRecoverySessions` is true) let a session signed in with a
  recovery code enroll a factor and then remove a lost one, or swap the only
  TOTP atomically. A removal must leave a factor enrolled since that session's
  authentication (409 `Authentication.FactorRequired` otherwise). New audit
  codes `Authentication.RecoveryTotpEnrolled`,
  `Authentication.RecoveryPasskeyEnrolled`, `Authentication.RecoveryFactorRemoved`
  and `Authentication.RecoveryTotpReplaced`; `SecurityEvent.RecoveryReplacement`;
  `AuthenticationCommit.KeepSessionId`;
  `IStrongAuthenticationStore.SupportsRevokeOthers`. A completed replacement
  revokes every other session of the subject in the same commit, also under
  `FactorChangeEffect.Preserve`. With the option on, the password plus one
  leaked recovery code is a full MFA takeover; enable it only when recovery
  codes are guarded as a full factor.
- Breaking: a host `IStrongAuthenticationAuthority` that answers
  `RequiredAssurance` Recovery for `EnrollFactor` or `RemoveFactor` now gets the
  Recovery-level replacement rules and audit codes above.
  `EfStrongAuthenticationStore.SupportsRevokeOthers` is true only when the
  context maps the interactive sessions.
- Factors: passkey `CreatedAt` is the service clock at enrollment (same value in
  production with `TimeProvider.System`).
- Identity routes: overloads `MapTasselliIdentity(configure, prefix)` and
  `MapTasselliPasswordRoutes(configure, prefix)` take a
  `TasselliIdentityRouteOptions` whose `RepairKinds` and `SetupKinds` choose the
  restricted sessions each route admits. The defaults, and the existing
  overloads, admit the same kinds as before; `/state` still admits every kind;
  an undefined kind or a null list throws when the routes are mapped. A call
  with a `null` literal is now ambiguous at compile time. The route table now
  lists PasswordChangeRequired on the credential-repair routes, as the code has
  admitted it since 0.26.0.
- Breaking: detection signal rows store a slot subject tag, HMAC of subject
  key, bucket and a random slot in [0, 8) under the frozen `fab-detect/1/tag`
  subkey, so the row count of a subject tag in a dump no longer repeats the
  subject's failed logins; the placement tag is random. The eraser and the
  decoy sweep read every slot tag and the single tag of 0.28, so older rows stay
  erasable and sweepable until their retention ends. A 0.28 node cannot read
  the new rows: a mixed 0.28 and 0.29 fleet and a rollback to 0.28 are not
  supported. No schema change.
- Audit: the new `Tasselli.Auditing.Tool` package installs `tasselli-audit`.
  `tasselli-audit verify <bundle> [--keys keys.json] [--checkpoints
  anchors.jsonl] [--json]` verifies a JSON Lines export offline with the same
  `AuditChainVerifier`. Exit code 0 means consistent and proven by a trusted
  key, 1 means issues found (`Unauthenticated` is labelled as not tampering), 2
  means a usage or input error. It verifies the `Records` and `Access` streams
  of a bundle only; there is no database mode.
- Analyzer: `Tasselli.Authoring` ships `TAS0101`, a warning on
  `ExecuteUpdate`, `ExecuteUpdateAsync`, `ExecuteDelete` and
  `ExecuteDeleteAsync` over a set of an `[AuditedRecord]` type, because those
  writes skip `SaveChanges` and so the audit trail. Set
  `dotnet_diagnostic.TAS0101.severity = error` to fail the build. Raw SQL is
  not checked. `Microsoft.CodeAnalysis.CSharp` 4.8.0 is a build-time
  dependency only; no Roslyn assembly reaches a consumer. A project that runs
  those calls on an audited set gets the warning on upgrade.
- Security: in 0.28 `AuditChainVerifier.VerifyBundleAsync` could report an
  export with its tail removed as valid: entries that ended before the
  manifest's `toSequence` were not flagged, a trusted checkpoint beyond the
  manifest's range was ignored, and a bundle without entries was valid even
  without trusted keys. Now the first two report `Truncated` and a bundle
  without entries is never valid. `POST /audit/{stream}/verify` with an
  explicit `toSequence` reported a deleted tail as `Unauthenticated` and
  ignored a trusted checkpoint beyond it; both now report `Truncated`. Verify
  again any export or range checked with 0.28.
- Known limitation: intents, action limits and access context rows that a
  registered store keeps outside the identity erasure context are not erased;
  the identity stage reports them `Failed` with `Erasure.StoreUnreachable` and
  the run stays `Incomplete`. The check accepts only the Tasselli EF stores over
  that context, so a decorated `IOneTimeIntentStore`, `IActionLimiter` or
  `IAccessContextStore` is reported unreachable on every run.
- Known limitation: a mail row held for an undecryptable preview is purged
  after `CompletedRetention`; the preview then stays until its own expiry and
  no later run finds it. Copy-list matching also removes another recipient's
  entry whose display name contains the subject's address.
- Known limitation: slot tags act only within one bucket, so a dump still shows
  the bucket row count and the distinct tag count; the dedup marker count still
  repeats one decoy's failures from one source.

### Upgrade to 0.29.0

- Generate and apply the one-time intent index migration (see Schema) before
  deploying, for every context that maps `OneTimeIntentConfiguration`.
- Check every 0.28 user id. Users whose id text is lowercase `"D"` Guid text
  keep their account keys, factors, passkeys and sessions. For any other text,
  delete the legacy `RefreshSessions`, `UserSessionCounters` and open
  `one_time_intents` rows before upgrading, expect those users to sign in again
  and enroll their factors again, and erase the rows under their old keys with
  `ILegacySubjectEraser` from a migration job. Until those rows are erased,
  `ProbeKeyRingAsync` counts each such account row as failed, and
  `BackfillFactorSummariesAsync` and `ClearFactorSummariesAsync` throw on every
  batch that holds one.
- Retire decoys created with a non-Guid user id before upgrading.
- Upgrade every detection node together; do not run an erasure while a 0.28
  node runs. A rollback to 0.28 is not supported. A 0.28 node's eraser misses
  the signals 0.29 nodes store, and its sweep queues those attempts again as
  recovered: a recovered signal has no source, so its deduplication key
  differs from the live signal's and it raises a second High alert per decoy
  and hour.
- Clients that read the authentication state must accept version 2.
- Review the per-account mail limits, the masked previews and the 409 on a
  refused password write; each is on by default or changes an answer.
- Hosts that implement `IDecoyCatalog` add its two new members; hosts that
  call `ISecuritySignalEraser.EraseSubjectAsync` move to the new signature.
- Verify again any audit export or range checked with 0.28.

## 0.28.0 (2026-11-24)

- License: Foundation is now released under the Mozilla Public License 2.0.
  The repository holds `LICENSE`, and every package declares the `MPL-2.0`
  license expression.
- Schema: no schema change for hosts that map nothing. A host that maps the
  detection tables generates a migration: `AddFoundationSecurityAlertTables`
  (`security_signals`, `security_alert_markers`, `security_alert_deliveries`)
  and `AddFoundationDecoyRegistryTable` (`security_decoy_registry`) on the
  context passed to `AddFoundationSecurityAlerts<TContext>`. The detection
  entities are internal, so a host cannot query them through its own model.
- Add three opt-in packages, `Fabricators.Detection`,
  `Fabricators.Detection.EntityFrameworkCore` and
  `Fabricators.Detection.AspNetCore`, and the `Fabricators.Detection.Drill.Tool`
  dotnet tool (`fab-drill`). A host that references none of them is unchanged.
- Add decoy accounts and decoy API credentials with
  `AddFoundationDecoys<TIdentityContext>`. The product implements
  `IDecoyAccountWriter` and `IDecoyPersonaSource`, and uses `IDecoyCatalog`
  (`GetExclusions`, `GetAllExclusions`) to keep decoys out of its own lists,
  counts and exports. `IDecoyProvisioner` creates accounts
  (`EnsureAccountsAsync`), plants credentials (`IssueCredentialAsync`,
  `RedisplayCredentialAsync`), retires a decoy (`RetireAsync`), rekeys the
  registry (`RekeyAsync`) and exports the escrow (`ExportRegistryAsync`). The
  registry is sealed in `security_decoy_registry` under `DecoyOptions.Key`.
- A decoy never gets a session. A correct decoy password answers exactly like
  a wrong one (option A), on every path: password login, second factor, email
  link, reset, passkey, OIDC, API credential and impersonation. A session
  backstop in `InteractiveSessionService` refuses and revokes any session for a
  decoy subject that a store or hook let through. Every refusal raises a
  signal; `fabricators.authentication.decoy_revoke_failures` counts the
  sessions the backstop could not revoke.
- Add the attempt seam: `IAuthenticationAttemptObserver` receives an
  `AuthenticationAttempt` (`Method`, `Outcome`, `Subject`, `Decoy`,
  `DecoyEntryId`, `NetworkPartition`, `ActorKey`, `SecretMatched`) for
  decoy matches. `AuthenticationAttemptMethod` and
  `AuthenticationAttemptOutcome` name the paths and results, including the new
  `AuthenticationAttemptMethod.ResetComplete` for a redeemed reset link. An
  observer must do no I/O; one that throws is swallowed and counted on
  `fabricators.authentication.attempt_observer_failures`.
- `CredentialService` and `InteractiveSessionService` gain public constructor
  overloads that take an optional `IDecoyCatalog` and the attempt observers; the
  existing constructors are unchanged and keep decoys off. The other
  authentication services receive both through dependency injection.
- A staff reset issued for a decoy (`IssueForSubjectAsync`) sends no link and no
  mail.
- Add honeypot routes with `UseFoundationHoneypots` and `HoneypotOptions`:
  paths no product route serves (including `/wp-admin*` and `/phpmyadmin*`
  prefixes), a per-source threshold and window, an aggregate summary, and
  optional login budget spending behind `TrustedClientAddress`. A mapped
  endpoint that matches a honeypot path fails startup or every request.
- Add `LoginNetworkKeys`, the public helper that returns the network attempt
  keys the login paths use for a partition, registered by
  `AddFoundationIdentity`.
- Add security alerts with `AddFoundationSecurityAlerts<TContext>` and
  `DetectionOptions`: a bounded queue and a sealed signal store, per-source,
  per-placement and per-decoy caps, deduplication into one updated alert,
  `ISecurityAlertRouter` and a durable delivery outbox with a dispatcher that
  leases rows and retries. `ISecuritySignalWriter.TryWrite` truncates
  attacker-influenced text at a UTF-8 boundary. Retention purges old signals and
  `ISecuritySignalEraser` removes a person's data. Set
  `HostOptions.ShutdownTimeout` to at least 90 seconds.
- Add two alert sinks. `AddWebhookSink` posts alerts signed with Standard
  Webhooks (`whsec_` secrets, up to three for rotation) over a client it owns
  outside `IHttpClientFactory`. `AddMailSink` sends through `IMailTransport`,
  never the mail outbox, and folds alerts above `MaxMailsPerHour` into an hourly
  digest.
- Add the decoy sweep, which recovers decoy login attempts from
  `authentication_audit` after a lost signal, and `AddFoundationDetectionDatabases`
  for database-per-tenant identity. Recoveries are counted on
  `fabricators.detection.sweep_recovered`.
- Add the security drill for test environments only: `AddFoundationSecurityDrill`
  and `MapFoundationSecurityDrill` (`POST /security/drill`) fire every drillable
  rule through the real pipeline and report which sinks delivered it.
  `AddFoundationSecurityDrill` registers nothing and `MapFoundationSecurityDrill`
  throws `Detection.DrillRefused` outside the gate. `fab-drill run` calls the
  route from CI.
- Add `DecoyRegistryEscrow.Decrypt` to recover the registry with an escrow
  recipient's private key when the decoy key is lost.
- Add the `Fabricators.Detection` meter: `fabricators.detection.signals`,
  `signals_dropped`, `alerts_suppressed`, `deliveries`, `delivery_lag`,
  `honeypot_hits`, `registry_reloads`, `sweep_recovered` and
  `retire_revocation_unsupported`. Add
  `fabricators.authentication.attempt_observer_failures` and
  `fabricators.authentication.decoy_revoke_failures` to the
  `Fabricators.Authentication` meter. No metric tag carries a source, login,
  subject or decoy rule name.
- Mixed fleets: a 0.27 node does not know decoys, so during a rolling deploy it
  sends a real reset or login mail to a decoy address and grants a session for
  a decoy whose password was cracked. The default (`Crackable = false`,
  `DecoyDomainMode.OperatorDomains`) is safe in a mixed fleet; `Crackable` and
  `DecoyDomainMode.TenantDomain` refuse to start until
  `DecoyOptions.AllNodesConfirmed` states that every node runs 0.28 with decoys
  registered. Setting it wrongly reopens that gap.

## 0.27.0 (2026-11-23)

- Schema: generate a migration before deploying 0.27.0 only if you map the new
  audit tables; each table is behind its own opt-in mapping and hosts that map
  nothing see no schema change.
- Add `IAccountDisplayNameSource` and `AccountDisplayNames`, one optional port
  that names an account in authenticators. Passkey registration uses `Name` and
  `DisplayName` for the WebAuthn user entity (the user handle stays the subject
  key); the TOTP enrollment URI uses `Name` as the account part of its
  `otpauth://` label, percent-encoded, and falls back to `UserId` for a name
  holding `:`. Both names are trimmed, normalized to NFC and replaced by their
  defaults when empty, over 64 UTF-8 bytes or holding control, format,
  private-use, unassigned or lone surrogate characters. Foundation resolves the
  source from the request scope, including on the identity routes; a hand-built
  `StrongAuthenticationService` takes it through a new constructor overload.
  Without a registration, or with a null result, passkey options and the TOTP
  URI are unchanged. Add `NativePasskeyOptions.RelyingPartyName` for the
  relying-party name shown at passkey registration.
- An OIDC login whose identity no account is linked to answers 403
  `Authentication.AccountNotLinked` with a single-use `registration` handle and
  `registrationExpiresAt` (`AccountNotLinkedError`). The product redeems it once
  with `FoundationOidcRegistration.RedeemAsync` from the same client context,
  creates and links the account, then calls `ContinueLoginAsync`, and
  `/login/browser/oidc/complete` starts the session.
  `FoundationIdentityOptions.OidcRegistrationLifetime` defaults to 10 minutes
  (1 to 30) and never runs past `StepUpMaximumAge` after the provider login.
  Foundation never links by email. No schema change: handles are stored as
  login continuations under one placeholder account row
  (`foundation.oidc-registration`).
- `PasswordResetLink` gains `Issuer` and `Context`, init-only, so one
  `IPasswordResetMailer` can tell a self-service reset from a staff-issued one
  and receive product data for the mail. `PasswordResetIssuer.SelfService` is
  the default; a link from `IssueForSubjectAsync` carries an issuer of kind
  `PasswordResetIssuerKind.Staff` with the actor key. New overloads
  `RequestAsync(login, networkPartition, context)` and
  `IssueForSubjectAsync(subject, actorKey, revokeSessions, context)` pass an
  optional `IReadOnlyDictionary<string, string>` to the mailer only: it is never
  stored, never put in the link or token, never audited and never logged. At
  most 16 entries, keys 1 to 64 characters, values 0 to 256 and never null
  (`PasswordResetLink.MaximumContext*`); beyond that the call throws
  `ArgumentException` before the login is looked up or any session ends. Values
  are not filtered, so a mailer that puts one in a mail header must encode it.
  The reset request route passes no context. The 0.26 signatures and the
  positional constructor stay.
- Report the impersonations a store ends in a cascade: `ImpersonationEnded` is
  now emitted after the commit, once per ended impersonation session (target as
  `Subject`, staff as `Actor`). This covers staff revoke-all and revoke-others,
  the target revoking it (by id, all or others), a staff password set, change,
  reset or replacing import with any session effect, a target self-service
  change that signs out other sessions, a staff reset issued with
  `revokeSessions`, and the new `InteractiveSessionService.InvalidateSubjectAsync`.
  Add `EndedImpersonation`, `PasswordWriteReport`, and the default members
  `IInteractiveSessionStore.RevokeSessionReportingAsync`,
  `RevokeOtherSessionsReportingAsync`, `InvalidateSubjectReportingAsync` and
  `IPasswordCredentialStore.WriteReportingAsync`. Their defaults call the 0.26
  member and report nothing, so third-party stores keep writing audit rows
  without events. A host that calls the store's `InvalidateSubjectAsync`
  directly gets no event; call the service method instead. The EF password write
  with `RevokeOthers` now also writes `Authentication.ImpersonationEnded` rows
  for the impersonations of the subject it revokes.
- `EfLoginContinuationStore.PurgeAsync` deletes expired continuations in
  batches of 500 rows, each its own statement, instead of one statement for the
  whole backlog; it returns the total and stops between batches on
  cancellation. Set the size from 1 to 1000 with `PurgeBatchSize` or
  `AddFoundationLoginContinuationStore<TContext>(purgeBatchSize)`.
- A password reset completion asks
  `IAuthenticationAccountResolver.ResolveSubjectAsync` after the link is spent
  and answers `PasswordResetStatus.Blocked` for a blocked account, writing an
  `Authentication.LoginBlocked` audit row, so a self-service or staff link
  issued before the block and presented during it no longer sets a password and
  stays spent after an unblock; a link nobody presents during the block works
  again after an unblock unless the host revokes it with
  `OneTimeIntentService.RevokeForSubjectAsync`. The reset route still answers
  400 `Authentication.InvalidProof`. `PasswordResetService` now refuses a
  resolver that overrides only one of `ResolveLoginAsync` and
  `ResolveSubjectAsync`.
- `OneTimeIntentService.RevokeForSubjectAsync(subject, purpose)` and
  `RevokeAsync(intentId)` delete outstanding unconsumed intents so they never
  redeem. A purpose also covers the purposes that start with it and a dot, so
  `PasswordResetService.Purpose` (now public) revokes self-service and staff
  reset links and `EmailLinkLoginService.Purpose` (now public) revokes email
  login links. They are backed by the new `IOneTimeIntentStore` default members
  `RevokeForSubjectAsync` and `TryRevokeAsync`, which throw
  `NotSupportedException` until implemented; the EF store implements both on
  SQLite, PostgreSQL and SQL Server with no schema change.
- `GET /auth/identity/password-policy` also returns
  `minimumLengthWithSecondFactor`, the minimum length the policy gives a subject
  with a second factor (8 with the default options).
- Add an optional operation audit trail (`Fabricators.Auditing`,
  `Fabricators.Auditing.EntityFrameworkCore`, `Fabricators.Auditing.AspNetCore`)
  for FDA 21 CFR Part 11 section 11.10(e): change capture through `SaveChanges`
  with reload or refusal of detached updates and deletes, derived types audited
  under their base, deferred hash-chain sealing, ES256-signed checkpoints with
  key validity windows, offline verification and JSON Lines and CSV export.
  Electronic signatures are not part of it.
- Add the access context: opt-in IP, user agent, client labels and consented,
  precision-reduced location on authentication events, with its own retention,
  erasure and per-account history; it works without the audit trail.
  Staff-performed events keep the client data under the staff member's key.
- Add an optional access chain that seals `authentication_audit` events per
  partition, with `BackfillAccessChainAsync` for earlier rows (before a cutoff,
  returning the range) and an option to exclude refresh events.
- Every audit export and verification is recorded as an `Audit.Exported` or
  `Audit.Verified` event in the inspected partition's access chain, naming the
  human present. Add `AddFoundationAuditSessionActor` so audit entries name the
  human present and the impersonated subject.
- Add audit export and verification routes that require host permissions per
  partition and a step-up requirement; verify takes the partition in the query
  string and accepts up to 256 trusted (anchored) checkpoints.
- Verification reports `Unauthenticated` for entries after the last verified
  checkpoint, so a verify that reaches past it is not valid until the next
  checkpoint; deleting checkpoints is detectable only against an external
  anchor. The sealer refuses a head that does not follow from the last signed
  checkpoint and backs off (`fabricators.audit.checkpoints_refused`,
  `fabricators.audit.checkpoints_skipped`).
- Matched-then-refused logins now write an `authentication_audit` row on every
  host, even when no audit route or chain is mapped:
  `Authentication.EmailLinkRejected` for email links and
  `Authentication.ExternalLoginRejected` for OIDC logins, including every first
  login of an unlinked provider identity. The row is written before the error is
  returned, so a failed write surfaces as a database error instead of the login
  error. Erasing an access context writes `Authentication.AccessContextErased`.
- `ClientReportedLocation.ConsentReference` is validated when set (at most 128
  characters, no control characters).
  `Fabricators.Authentication.EntityFrameworkCore` now depends on
  `Fabricators.Auditing`.

## 0.26.0 (2026-11-23)

- Schema: generate and apply the 0.26.0 migration before deploying 0.26.0. The
  changes are additive and nullable, and 0.25 nodes ignore them, so the
  migration can run while 0.25 nodes still serve; without it 0.26.0 fails at
  the first query that materializes an account or a session.
  `authentication_accounts` gains `PasswordChangeRequiredUtcTicks`;
  `one_time_intents` gains `Login` (email login links only, cleared at
  consumption); `interactive_sessions` gains `ContextKey`, `Persistent`,
  `ActorAccountKey`, `ActorSessionId`, `ActorSecurityVersion` and
  `ActorSessionVersion` and the index `(ActorAccountKey, RevokedUtcTicks)`; the new table
  `authentication_login_continuations` is mapped by
  `LoginContinuationConfiguration`.
- Remove `FoundationAssuranceOptions.LegacyStepUpHeader`. Only `StepUpHeader`
  (`X-Fabricators-Step-Up` by default) is read and sent in CORS preflights; a
  request that carries only `X-Identity-Step-Up` is treated as carrying no
  proof. Hosts that set the property stop compiling, and assemblies compiled
  against 0.25 that set it throw `MissingMethodException`. Move clients to
  `X-Fabricators-Step-Up` before taking 0.26.0.
- `StrongAuthenticationException.ClientError` maps
  `Authentication.ReauthenticationRequired` (401), `Authentication.InvalidProof`
  (400) and `Authentication.Conflict` (409), and the new codes
  `Authentication.AccountBlocked` (403), `Authentication.AccountNotLinked` (403)
  and `Authentication.LastLoginMethod` (409). An exception that escaped with one
  of the first three to `UseFoundationExceptionHandler` now answers a 4xx
  `ResultEnvelope` instead of 500. Add `AccountBlockedError`, registered for
  serialization by `AddFoundationPasswords` and `AddFoundationIdentity`.
- Add `ILoginProviderLinks` and mark `IExternalAccountLinks` obsolete (removed
  in 0.28). `AuthenticationStateService` lists the linked providers from
  `ILoginProviderLinks` when it is registered and from `IExternalAccountLinks`
  otherwise, resolved per request; hosts that register only the old port keep
  their `/state` output. The 0.25 constructor stays and the container uses the
  new one.
- Add `IIdentityPolicyProvider`: the password policy and the MFA policy are
  resolved per check, once per subject per request scope, from the product's
  provider. `AddFoundationPasswords` and `AddFoundationIdentityPolicy` register
  `OptionsIdentityPolicyProvider` unless the host registered its own, which
  then replaces the options entirely; the default reads `IOptionsMonitor`, so
  configuration-bound options apply on reload. Add `PasswordPolicyChecker`, the
  optional `IPasswordCandidateCheck` ports (run in registration order after the
  declarative policy), `FoundationMfaOptions.AllowedFactors` (only an allowed
  factor kind counts for compliance) and the `PasswordCredentialOptions`
  members `MinimumLengthWithSecondFactor`, `MinimumCharacterClasses`,
  `Enforcement` and `ChangeSessionLifetime`. `AuthenticationPolicyEvaluator`
  gains a constructor that takes the provider, `MfaPolicyAsync` and pure
  `Evaluate` and `EvaluateTenant` overloads that take an `MfaPolicy`; the 0.25
  overloads evaluate the default provider's policy. An invalid policy throws
  `InvalidOperationException`; a password write fails closed when the provider
  or a candidate check throws.
- Behavior change: subjects with an allowed second factor may set and reset
  passwords from 8 characters (`MinimumLengthWithSecondFactor`, effective value
  at most `MinimumLength`); password-only subjects keep 12. Set
  `MinimumLengthWithSecondFactor = MinimumLength` to keep the 0.25 rule.
- Behavior change: password length counts Unicode scalar values, not UTF-16
  units, so a password that reaches the minimum only through astral-plane
  characters can be rejected at set or reset. Login is unaffected.
- Behavior change: `PasswordResetService.CompleteAsync` checks the policy of the
  link's subject after the token matched and before the link is spent. A link
  that does not match now answers `Invalid` before any policy is resolved, where
  0.25 answered `PolicyRejected` for a bad token with a short password; this
  stops probing the policy with made-up tokens.
- Behavior change: a proof or factor enrollment commit that loses the account
  version race only to another completion, session start or factor-usage write
  is retried (while each retry follows another committed write, at most 32
  attempts within 5 seconds, then `Authentication.Conflict`), with the consumed
  TOTP step, recovery code or passkey counter checked again on the fresh
  account. Two simultaneous correct logins of one subject, including the first
  logins of a subject without an account row, now both succeed. A race with a
  security write (security, session or credential version moved) is never
  retried and mints no proof; a challenge spent concurrently answers
  `Authentication.InvalidProof`.
- Add known but blocked accounts: `IAuthenticationAccountResolver` gains the
  default member `ResolveLoginAsync`, returning `AccountResolution`, and
  `PasswordLoginStatus.Blocked` with `PasswordLoginResult.BlockedReason` and
  `HasSecondFactor`. A blocked account takes the same reads and the same single
  verification as any other; a wrong password answers `Failed`, and only a
  correct one answers `Blocked`, with no proof and no rehash, the login-name
  attempt given back and an `Authentication.LoginBlocked` audit row. With
  `HasSecondFactor` set, never reveal the block to the client until every factor
  succeeded. `ILoginProviderLinks` gains the default member `ResolveAsync` for
  Foundation OIDC login. Upgrade note: `IPasswordCredentialStore` gains the
  default member `RecordLoginBlockedAsync`, which writes nothing, so a
  third-party store writes no `Authentication.LoginBlocked` row until it
  implements it.
- Add the post-login hook: `IPostLoginHook`, `PostLoginContext` and the scoped
  `LoginFlowScope`, which Foundation login flows fill and a host that calls
  `LoginWithInformationAsync` itself may fill. `InteractiveSessionService`
  gains a constructor that takes the hooks and the scope; the 0.25 constructor
  stays, `AddInteractiveSessions` registers `LoginFlowScope` and the container
  uses the new constructor. Hooks run in registration order after each new
  session and never on a replayed request (`SessionGrant.Replayed`, which is
  never stored and is not part of the grant's equality). A failing hook,
  including one cancelled after the session committed, is counted on
  `fabricators.post_login.failures` and the login succeeds. Upgrade note: at
  most once per session relies on the session store setting `Replayed` in its
  replay branch, as the EF store does; with a third-party store written against
  0.25 hooks run again on a replayed login, so make them idempotent by
  `Session.Id`.
- Add transient logins: `SessionLoginOptions` and a `LoginWithInformationAsync`
  overload that takes it, `SessionStart.Persistent`, `SessionState.Persistent`
  and `InteractiveSessionOptions.TransientAbsoluteLifetime` (12 hours, at least
  1 minute; the effective value is at most `AbsoluteLifetime`). A transient
  session is capped through `SessionStart.AbsoluteLifetime`, whether or not
  the store keeps the flag, and its browser cookies are written without
  `Expires` on login and on every refresh. `/auth/session/{profile}/login`
  accepts an optional `persistent` member; omitted, nothing changes. Use
  transient logins only once every node runs 0.26.0: a 0.25 refresh writes
  persistent cookies.
- Add `PasswordPolicyEnforcement.RequireChangeAtLogin` enforcement. A correct
  password login re-checks the password against the subject's policy and
  records the result on the account through the new
  `IPasswordCredentialStore.MarkComplianceAsync`, conditioned on the credential
  version read before the hash, so the rehash of the same login does not skip
  it and a concurrent set wins. A failing provider, candidate check or store
  lets the login through (`fabricators.password_login.recheck_failures`); a
  store without the member is counted on
  `fabricators.password_login.compliance_unsupported`.
  `FoundationSessionPrincipalSource` then restricts the subject's sessions
  with the new `SessionRestrictionKind.PasswordChangeRequired` for
  `ChangeSessionLifetime`, after the product restriction and `SetupRequired`.
  Add `PasswordCredentialService.ChangePasswordAsync` (current password under
  the reauthentication limits, an `Authentication.PasswordChanged` audit row)
  with `FactorChangeSessionEffect.RevokeOthers`, `PasswordWrite.KeepSessionId`,
  `PasswordWrite.SelfService` and `IPasswordCredentialStore.SupportsRevokeOthers`:
  the EF store revokes the subject's other sessions in the write transaction;
  options, authority policies, `SetPasswordAsync` and `ImportAsync` reject
  `RevokeOthers`. A set, reset or changing import clears the marker, and
  `AuthenticationFactorSummary` and `AuthenticationFactorState` gain
  `PasswordChangeRequired`. The password reauthentication and factor listing
  and enrollment routes also admit `PasswordChangeRequired` sessions, and an
  enrollment lifts a stored `SetupRequired` or `PasswordChangeRequired`
  restriction only once no restriction applies. The default stays `OnChange`,
  which writes no marker and produces no new kind. Rollout: enable
  `RequireChangeAtLogin` only once every node runs 0.26.0. A 0.25 node rejects
  sessions with the new kind as invalid, and a password set or reset on a 0.25
  node does not clear the marker, so 0.26 nodes keep restricting that subject's
  sessions, OIDC and passkey logins included, until a 0.26 node writes the
  password or the next password login re-checks it.
- Add the login continuation: `LoginEpoch`, `LoginContinuation`,
  `ILoginContinuationStore` with `EfLoginContinuationStore`
  (`AddFoundationLoginContinuationStore`, also called by
  `AddFoundationPasswordStore`) and the scoped `LoginFlowService`, registered
  by `AddFoundationIdentityPolicy` and resolved only by the 0.26 login routes.
  The account versions read before the primary are checked again at every
  step and on the reads that stamp a challenge or mint a proof; each
  continuation allows 5 attempts and one consumption; a retry with the same
  `requestId` after a lost response gets the same session, a second submit of
  a `requestId` still in progress answers `Authentication.Conflict`, and after
  a wrong code the same `requestId` may be sent again with the right one.
  A blocked subject with a second factor gets `Authentication.AccountBlocked`
  only after the factor succeeded. New `FoundationIdentityOptions` members
  `ContinuationLifetime` (5 minutes when null, 30 seconds to 15 minutes when
  set, the effective value at most `StepUpMaximumAge`), `SecondFactorPairLimit`
  and `SecondFactorSubjectLimits`; a correct second factor gives its subject
  and pair attempts back. `PasswordLoginResult` gains `Epoch`, and `Succeeded`
  now also carries `VerifiedAt` and `SecurityVersion`. Purge expired
  continuations with `ILoginContinuationStore.PurgeAsync` from the pruning job.
- Add `MapFoundationLogin` and `MapFoundationPasswordRoutes`; `MapFoundationIdentity`
  still maps only the 0.25 routes. `MapFoundationLogin` maps, per profile,
  `POST /login/{browser|native}/password` and the second factor routes
  (`/second-factor/totp`, `/recovery`, `/passkey` and `/passkey/complete`)
  through `VerifyLoginAsync` and `LoginFlowService`; a signed-in answer is the
  session grant with a leading `status: "signedIn"`, and a second factor
  prompt is `status: "secondFactorRequired"` with `continuation`, `methods` and
  `expiresAt`. `MapFoundationPasswordRoutes` maps `GET /password-policy`
  (anonymous, `minimumLength`, `maximumLength`, `minimumCharacterClasses`),
  `POST /password` (change) and, with `ResetEnabled`, `POST
  /password-reset/{profile}/request` (202) and `/complete`. Each call throws
  `InvalidOperationException` at map time naming the missing registration.
- Behavior change: `GET /auth/identity/state` gains `password` (`changeRequired` and the
  `policy` of the subject, omitted without the password services) and
  `mfa.allowedFactors`. `AuthenticationStateService` takes an optional
  `PasswordPolicyChecker` in its new constructor.
- Behavior change: on the Foundation identity routes, a rejected password
  answers 422 with a `FieldValidationError` (`field` `newPassword`, the reason
  as `description`, `max` for too long); `StrongAuthenticationException.ClientError`
  and `UseFoundationExceptionHandler` keep the 0.25 `Error.Validation` body.
  Enrolling a factor kind outside `Mfa.AllowedFactors` on the identity
  enrollment routes answers 403 `Authentication.MethodUnavailable`.
- Add email link login: `EmailLinkLoginService`, `IEmailLinkLoginMailer`,
  `EmailLoginLink` and `FoundationIdentityOptions.EmailLink` (`Lifetime` 15
  minutes, 5 minutes to 1 hour; `SameClient` true; `PairLimit`, `LoginLimits`
  and `NetworkLimit`; `MinimumDuration` 400 ms, 0 to 2 seconds). With an
  `IEmailLinkLoginMailer` registered, `MapFoundationLogin` maps, per profile,
  `POST /login/{browser|native}/email-link` (202 for every login, padded to
  `MinimumDuration`; 429 only for the network limit) and
  `/email-link/complete`, which signs in or answers the second factor prompt
  with the link token as `continuation`; every link failure answers 400
  `Authentication.InvalidProof`. With `SameClient` only the client context that
  requested the link can redeem it, which blocks login CSRF through mailed
  links; a mail client that opens another browser gets `InvalidProof`. A
  password or factor change invalidates outstanding links, and a retry with the
  same link and `requestId` after a lost response gets the same session.
  Requires `LoginMethods.EmailLink`, which now fails at map time without a
  mailer. `PostLoginContext.EmailLinkLogin` carries the login the link was
  mailed to, kept in the new `OneTimeIntent.Login` until the link is consumed.
  A link consumed by a concurrent request that has not finished yet answers
  409 `Authentication.Conflict`; submit again with the same `requestId`.
- Add OIDC login through Foundation for browsers:
  `AddFoundationIdentityOidcLogin` registers `FoundationOidcLoginCompletion` as
  `IOidcLoginCompletion` unless the host registered its own, and
  `MapFoundationLogin` then maps `POST /login/browser/oidc/complete`. The
  product's begin route passes `FoundationOidcLogin.CreateContext` (an XHR with
  `X-Session-CSRF`) to `OidcLoginBridge.BeginAsync`; the callback resolves the
  identity through `ILoginProviderLinks.ResolveAsync` and sets the
  `{CookiePrefix}continuation` cookie, bound to the session client from the
  begin, so Apple's cross-site form POST works without the session cookies.
  The finish signs in or answers the second factor prompt; a subject that is
  not linked answers 403 `Authentication.AccountNotLinked`, a blocked one 403
  `Authentication.AccountBlocked` (after the factor when it has one), and a
  missing or foreign cookie 400 `Authentication.InvalidProof`. A product
  completion calls `FoundationOidcLogin.CompleteLoginAsync` for the contexts it
  does not handle. Start fails without `AddFoundationIdentity`, an
  `ILoginProviderLinks` or an `ILoginContinuationStore`. Provider `amr` and
  `acr` never count as local MFA.
- Add `MapFoundationLoginProviders`: `DELETE /login-providers/{providerId}`
  unlinks an external provider after a current step-up through
  `ILoginProviderLinks.UnlinkAsync`. When the subject has no password and no
  passkey the port must refuse to remove the last link, answered as 409
  `Authentication.LastLoginMethod`. The call throws at map time without an
  `ILoginProviderLinks`.
- Add session assertions for a stateless BFF. The assertion never authorizes
  an API call: every API request is still authenticated by the opaque access
  token and the session row and authorized by the product; a BFF uses the
  assertion for routing, rendering and early rejection only.
  `AddFoundationSessionAssertions` (opt-in, requires `AddFoundationSessionHttp`)
  takes 0 to 4 P-256 keys in `SessionAssertionOptions.Keys` (the first signs;
  an invalid PEM, a non-P-256 key or a bad key id fails start) and issues a
  compact ES256 JWS (`typ` `foundation-session+jwt`; claims `iss`, `aud`,
  `sub`, `auth`, `sid`, `iat`, `exp` = the access token expiry, `asr`, `aat`,
  and when present `rst`, `ctx`, `act`, `prd`) wherever a grant is written:
  browsers get the `{CookiePrefix}context` cookie (session cookie for a
  transient login), native grants a `context` member. An assertion over 3,800
  encoded bytes or a failing `ISessionClaimsSource` issues none, deletes the
  cookie (native `context` is null) and is counted on
  `fabricators.session_assertions.skipped`; the login still succeeds. Logout
  and revoke-all also delete the cookie. `MapFoundationSessionContext` maps
  `POST /session-context` (`{contextId}`, checked with
  `ISessionClaimsSource.CanSelectContextAsync`, kept on
  `interactive_sessions.ContextKey` and re-checked at every refresh),
  `GET /jwks` (`Cache-Control: public, max-age=300`, never a private member)
  and `GET /session` (the payload as JSON plus `expiresAt`, the introspection
  fallback). Rotate keys by adding the new key second, waiting at least the
  JWKS cache time plus any BFF key cache, moving it first, waiting
  `AccessLifetime`, then removing the old one. Without the registration every
  session response keeps its 0.25 body and `Set-Cookie` headers.
- Add staff impersonation (`FoundationIdentityOptions.Impersonation`, off by
  default; enable it only once every node runs 0.26.0, because 0.25 nodes
  ignore the actor columns). `MapFoundationImpersonation` maps
  `POST /impersonation/{browser|native}` (`{userId, reasonCode, requestId}`)
  for a staff session with a fresh MultiFactor authentication
  (`StartFreshness`) whose own MFA policy is met and that the product's
  `IImpersonationAuthorizer` allows. The grant replaces the caller's
  credentials, the staff session is revoked in the same transaction
  (`IInteractiveSessionStore.StartImpersonationAsync`), and the session lives
  at most `MaximumLifetime`, is never persistent and never counts toward
  `MaximumSessions`. It stays valid only while the staff account keeps its
  security and session versions, the staff principal still resolves and the
  authorizer allows it again at every refresh (a shorter renewed grant caps
  it); staff revoke-others or revoke-all from any device and any staff
  password change also end it. Ending or expiry leaves the client signed
  out. Inside it the target's own MFA setup and password change
  rules are not applied (`SessionPrincipal.RestrictionIsCredentialSetup`), a
  product restriction is, tenant MFA is judged on the staff's factors, and
  step-up, factor management, password reauthentication and change, unlink,
  `/elevate`, revoke-all, revoke-others, nested starts and OIDC link begins
  (`OidcLoginPurpose.Link`) answer 409
  `Impersonation.ActorRefused` (`ImpersonationActions` names the action).
  Every `RequireFoundationAssurance` gate and
  `StrongAuthenticationService.RequireCurrentAssuranceAsync` call answers the
  same 409 inside impersonation unless the endpoint carries the new
  `AllowImpersonation()`. `AuthenticationActor` gains `Impersonator` and
  `ImpersonationAllowed`; a host authority that builds actors itself must copy
  them. `SessionState` gains `Actor` and `ContextId`, `/auth/session/me`, the
  grants and `/state` gain `actor` in impersonation sessions only, and
  `PostLoginContext.Actor` and `IdentityPolicyContext.Actor` (tenant MFA
  check and `/state`) are set. Audit rows
  `Authentication.ImpersonationStarted` and `Authentication.ImpersonationEnded`
  are written on both accounts, and every row written inside an impersonation
  session carries the staff `ActorKey`.
- Add `PasswordResetService.IssueForSubjectAsync(subject, actorKey,
  revokeSessions = true)`, a staff-issued password reset for trusted callers
  (no route; the product decides who may reset whom, including impersonating
  staff and staff or more privileged targets, and rate-limits its tool). By
  default it ends every session of the subject through the actor-keyed
  `InvalidateSubjectAsync`, then issues a link with the purpose
  `foundation.password-reset.staff.` plus 32 hex characters of the actor key's
  digest, writes the audit row `Authentication.PasswordResetIssued` with the
  actor key, and hands the link to `IPasswordResetMailer`. The token never
  returns to the caller; a mailer exception does. `CompleteAsync` accepts these
  links and writes `Authentication.PasswordReset` with the issuing actor key.
  `IPasswordCredentialStore` gains `RecordEventAsync` and
  `FindResetIssuerAsync`, default members that throw `NotSupportedException`;
  the EF store implements both. Needs `ResetEnabled`. The current password
  keeps signing in until the reset completes; for immediate lockout combine it
  with `PasswordPolicyEnforcement.RequireChangeAtLogin` or revoke the
  credential in the host. Actor keys `foundation.password-reset` and
  `foundation.password-reset.staff` are reserved. The EF
  `InvalidateSubjectAsync` now also writes `Authentication.ImpersonationEnded`
  for impersonations of the subject it revokes and ends every impersonation
  the subject started as staff.
- Add `ISecurityEventObserver`, `SecurityEvent` and `SecurityEventKind`. After
  a write commits, in the request, Foundation awaits every registered observer
  in registration order and reports `PasswordSet`, `PasswordReset`,
  `PasswordChanged`, `PasswordImportedReplace`, `PasswordResetIssued` (staff
  issue only), `FactorEnrolled`, `FactorRemoved`, `RecoveryCodesRegenerated`,
  `FactorsReset`, `LoginProviderUnlinked`, `ImpersonationStarted` and
  `ImpersonationEnded` (logout or revoke of the impersonation session, or
  an end at refresh or authentication; ends cascaded by the store, such as
  staff revoke-all or a staff password write, are audit rows only in 0.26). Logins, rehash, an `IfAbsent` import, self-service reset requests,
  failed writes and impersonation expiry report nothing. An observer exception
  is swallowed and counted on `fabricators.security_events.failures`
  (`Fabricators.Authentication` meter); the `authentication_audit` row stays the
  durable record. Events carry no token, password or code.
  `StrongAuthenticationService` gains a public constructor that takes
  `IEnumerable<ISecurityEventObserver>` after the `AuthenticationActorScope`;
  both 0.25 constructors stay. A host that registers a factory for
  `StrongAuthenticationService` gets no events.
- Passkey login and email link login answer known but blocked accounts as
  password and OIDC login do. `IAuthenticationAccountResolver` gains the
  default member `ResolveSubjectAsync`, which answers `Active`; override it to
  report blocked subjects to discoverable passkey login, which answers 403
  `Authentication.AccountBlocked` only after an assertion that would sign in,
  with no proof and no session, and otherwise the answer of an active subject.
  Behavior change for a host whose `ResolveLoginAsync` reports blocked
  accounts: email link requests now resolve through it and mail blocked
  accounts as active ones, and the completion answers the block after the link
  without a second factor, or after the factor with one; with an intent store
  that keeps no login the completion asks `ResolveSubjectAsync`, so override
  both. A resolver that overrides only one of `ResolveLoginAsync` and
  `ResolveSubjectAsync` throws `InvalidOperationException` when Foundation
  first resolves it; override both or neither. `ResolveSubjectAsync` must name
  the subject it was asked about, or the sign-in fails with a 500. An email link
  whose mailed login now resolves to a different account answers
  `Authentication.InvalidProof`. Both sign-ins write an
  `Authentication.LoginBlocked` row through the new default member
  `IStrongAuthenticationStore.RecordLoginBlockedAsync`, which the EF store
  implements, so no `IPasswordCredentialStore` is needed. A host whose resolver
  never reports `Blocked` sees no change.
- Rollout: session assertions and context selection are safe while 0.25 nodes
  still run.

## 0.25.0 (2026-11-22)

- Add password credentials. `AddFoundationPasswords` registers
  `PasswordCredentialService` and `IPasswordCredentialImporter`;
  `AddFoundationPasswordStore<TContext>` stores one hash per account in the new
  `authentication_passwords` table, encrypted under a purpose bound to the
  account key, and registers `EfAuthenticationAttemptLimiter`, which counts
  attempts in its own committed transaction. `VerifyLoginAsync` returns
  `Succeeded` with a Login proof for `/auth/session/{profile}/login`,
  `SecondFactorRequired` without a proof, `Failed` or `Throttled`; unknown
  logins, missing passwords, wrong passwords and unsupported hashes run one
  verification against the stored hash or a dummy, do the same store reads and
  write one `Authentication.PasswordRejected` audit row. They take the same time
  only while the stored hash has the dummy's parameters:
  `PasswordCredentialOptions.DummyHash` sets the dummy, for example to the
  parameters of imported hashes, and must pass `IsSupportedHash`.
  `ReauthenticateAsync` returns a Primary StepUp proof. `SetPasswordAsync`
  bumps the credential version and, by default, ends every session.
  `ImportAsync` stores existing hashes the hasher accepts, as they are: an
  `IfAbsent` import into an empty slot changes no version. A weaker supported
  hash is rehashed on the next successful verification.
- Add the attempt limits: login pair (login plus network) 10 per 15 minutes,
  login name 100 per hour and 500 per day, network 300 per 15 minutes,
  reauthentication 10 per minute and 200 per day per subject, and a
  process-wide cap on concurrent hash computations
  (`MaximumConcurrentVerifications`, the processor count by default). Every key
  is taken before verification and counts successes, except the login name key,
  which a password that verifies gives back through the new
  `IAuthenticationAttemptLimiter.ReleaseAsync`, best effort, with failures
  counted on `fabricators.password_login.release_failures`. A third party can
  still spend failures on a login and block its password login, the correct
  password included, for up to a day. A null or `"anonymous"` network skips the network
  keys.
- Add `IPasswordHasher.IsSupportedHash` as a default interface method that
  throws `NotSupportedException`; `AddFoundationPasswords` probes it at start.
  `Argon2idPasswordHasher` accepts argon2id and argon2i v19 up to four times its
  memory cost, t and p up to 4.
- Add `PasswordResetService` (service only; routes come in 0.26.0) and the
  `IPasswordResetMailer` port, enabled by `ResetEnabled`. `RequestAsync`
  answers alike, and takes at least `ResetMinimumDuration`, for known and
  unknown logins, reports only the network limit and swallows delivery
  failures; `CompleteAsync` redeems a single-use `foundation.password-reset`
  link bound to the credential version. Failures and padding overruns are
  reported on the `Fabricators.Authentication` meter, which
  `AddFoundationObservability` now subscribes to.
- Add the Foundation identity policy: `FoundationIdentityOptions` (MFA by
  global rule, subject roles, tenant roles and `EnforceFrom`; login, step-up and
  reauthentication methods; session age, step-up age, elevation lifetime and
  passkey-login limits), the `IAuthenticationFactsSource` port,
  `AuthenticationPolicyEvaluator`, `FoundationAuthenticationPolicy` for host
  authorities to delegate to and `FoundationSessionPrincipalSource`, which
  issues SetupRequired sessions to subjects that need a factor.
  `RequireFoundationTenantMfaAsync` enforces the tenant rule where the product
  calls it.
- Add `AddFoundationIdentity` and `MapFoundationIdentity` (`/auth/identity`):
  authentication state version 1 at `/state`, password reauthentication, factor
  listing, enrollment and removal, recovery codes, TOTP and passkey step-up, and
  discoverable-only passkey login for both profiles. A factor enrollment lifts a
  Foundation SetupRequired restriction once the rules are met. The step-up
  routes admit SetupRequired and EnrollmentOnly sessions. While the restriction
  is in place, their proofs reach only the routes it admits; once it is lifted,
  an unexpired one is accepted like any other. A TOTP or passkey enrollment
  begun with a step-up proof records it on the challenge
  (`AuthenticationChallenge.StepUp`, `ChallengeStepUp`), on one challenge per
  request at most, and its completion accepts that proof in place of a new or
  weaker one while the challenge, the session and the account's security and
  session versions are unchanged; this applies to any route that calls the
  enrollment services behind `AcceptFoundationStepUp()`.
- Add endpoint assurance: `RequireFoundationAssurance(level, maximumAge,
  allowElevation)` and `AcceptFoundationStepUp()` redeem a proof sent in the
  `X-Fabricators-Step-Up` header after authorization admitted the request, once
  per request. `FoundationAssuranceOptions.LegacyStepUpHeader` accepts a second
  header name, null by default. Add `AssuranceRequirement` and the
  `RequireCurrentAssuranceAsync(AssuranceRequirement, bool)` and
  `RedeemAsync(..., AssuranceRequirement)` overloads, and
  `AuthenticationActorScope` with the `RunAsAsync` seam and the step-up overlay.
  `StrongAuthenticationService` gains a constructor that takes the scope before
  the optional passkey verifier, which `AddStrongAuthentication` selects; the
  5-argument constructor is kept.
- Add opt-in denials: `WithFoundationDenials()` and
  `AddFoundationAuthorizationResults()` answer an endpoint's challenges and
  forbids with a `ResultEnvelope`. Add `FoundationAuthorizationFailureReason`,
  `IFoundationAuthenticationFailureFeature`, which the FoundationSession scheme
  now sets when it rejects a request, and `FoundationDenialMetadata`.
- Add `IRetryAfterException` in Kernel: `UseFoundationExceptionHandler` sends
  `Retry-After` for an exception that implements it and carries
  `RetryAfterSeconds` with a 429 or 503 `RetryAfterError`.
  `StrongAuthenticationException` implements it.
- Add `IReauthenticationProviderCatalog`, registered by `AddFoundationOidc` with
  the providers whose `SupportsReauthentication` is true, and the product port
  `IExternalAccountLinks`.
- New codes: `Authentication.InvalidCredentials` (400),
  `Authentication.PasswordPolicy` (422), `Authentication.AttemptsExceeded` (429
  with `Retry-After`), `Authentication.MfaLoginRequired` (401) and
  `Authentication.MfaSetupRequired` (403) map through
  `StrongAuthenticationException.ClientError`; `Authentication.AccessDenied`
  maps to 403 when the identity policy, the tenant check or `/state` throws it
  and stays unmapped elsewhere. The existing codes
  `Authentication.PrimaryRequired` (password reauthentication below Primary)
  and `Authentication.Unauthorized` (the API-key code, now also for the
  assurance wrapper without a session) are answered as 401 by the new routes and
  wrapper.
  New audit events: `Authentication.PasswordSet`, `PasswordReset`,
  `PasswordImported`, `PasswordRehashed` and `PasswordRejected`.
- Schema: no change for a host that opts into nothing. A host that adopts
  passwords adds `authentication_passwords` through
  `AuthenticationPasswordConfiguration`, plus `action_limits` and, with reset,
  `one_time_intents` when it does not have them yet.

### Upgrade to 0.25.0

- A host that calls none of the new registrations keeps its schema, wire
  output, policy and binaries: the denial handler acts only on endpoints that
  opt in, `ClientError` only gains new codes (see the next item for a host that
  throws them itself), `Retry-After` is added only for
  exceptions that carry `RetryAfterSeconds`, the session handler writes the same
  bodies and `/auth/session/*` keep their flat `{code, traceId}` shape.
  `AddFoundationOidc` registers the provider catalog, which only the identity
  state reads.
- A host that throws its own `StrongAuthenticationException` with
  `Authentication.InvalidCredentials`, `Authentication.PasswordPolicy`,
  `Authentication.AttemptsExceeded`, `Authentication.MfaLoginRequired` or
  `Authentication.MfaSetupRequired` behind `UseFoundationExceptionHandler` now
  gets 400, 422, 429 (with `Retry-After`), 401 or 403 instead of 500.
- To adopt passwords: put `Primary` in `StrongAuthenticationOptions.Methods`,
  call `AddFoundationActionLimiter` and `AddFoundationPasswordStore`, register a
  hasher that implements `IsSupportedHash` (`Argon2idPasswordHasher` does) and an
  `IAuthenticationAccountResolver`, apply `AuthenticationPasswordConfiguration`
  and generate the migration. While imported hashes keep older parameters, set
  `DummyHash` to a hash at those parameters so that wrong passwords and unknown
  logins take the same time. `AddFoundationIdentity` with passwords fails at
  start without an `IPasswordCredentialStore` and an
  `IAuthenticationAttemptLimiter`. Supply the client IP through `UseBffClientIp` or
  forwarded headers so the network keys apply.
- To adopt the identity routes: implement `IAuthenticationFactsSource`, register
  any custom `ICorsPolicyProvider` and `IAuthorizationMiddlewareResultHandler`
  before `AddFoundationIdentity`, build host actors with `SessionClient.Binding`,
  and allow `X-Fabricators-Step-Up` in the CORS policy of product endpoints that
  accept it. Do not add assurance conventions to the group
  `MapFoundationIdentity` returns: they also apply to the anonymous passkey-login
  routes.
- A host `IStrongAuthenticationStore` must keep `AuthenticationChallenge.StepUp`
  as it keeps `CredentialVersion`, on `ReadChallengeAsync` and
  `TryReserveAttemptAsync` alike. A store that drops it everywhere only loses
  the one-proof enrollment; one that keeps it on read but drops it on reserve
  answers that completion 400 `Authentication.InvalidProof`, and the enrollment
  starts again. The Entity Framework store keeps it in the protected payload,
  with no schema change.
- Clients: branch on the new codes. 401 `Authentication.MfaLoginRequired` means
  sign in again with a second factor, not step up; a 429 carries `Retry-After`.
  A passkey-login complete request is not replayable; after a lost response,
  restart from begin.
- Enable MFA rules and `ElevationLifetime` only once every node runs 0.25.0.
  `LegacyStepUpHeader` is for one release and goes away in 0.26.0.
- Guides: `docs/content/passwords.md`, `docs/content/identity-http.md`,
  `docs/content/authorization.md` ("Combine permission and assurance"),
  `docs/content/strong-authentication.md` ("Endpoint assurance and the actor
  seam"), `docs/content/action-limits.md` ("Limits used by Foundation") and
  `docs/content/one-time-intents.md` ("Password reset links").

## 0.24.0 (2026-11-19)

- Add session elevation: with `SessionPolicy.ElevationLifetime` set (1 to 15
  minutes, null by default), `InteractiveSessionService.ElevateAsync` and
  `POST /auth/session/{browser|native}/elevate` consume a fresh StepUp proof
  bound to the session (TOTP, passkey or `CompletePrimaryStepUpAsync`, never a
  recovery code) and store a window that starts at the proof's authentication
  time and ends after the lifetime or at the session's absolute expiry,
  whichever comes first, with one `Authentication.SessionElevated` audit.
  `SessionState.Elevation`, `AuthenticationActor.Elevation`, the advisory
  `fabricators:elevated_until` claim and `elevatedUntil`/`elevatedAssurance` on
  session responses expose it. Refresh keeps it; a factor change, a restriction
  or a tighter policy drops it. A rejected proof on `/elevate` answers 400
  (`Authentication.InvalidProof` or `Authentication.InvalidInput`) and leaves
  the session as it was; a missing CSRF token or an expired session stays 401.
- Behavior change: `/elevate` is mapped on every host that calls
  `MapFoundationSessions` and answers 403 `Authentication.ElevationUnavailable`
  while elevation is not configured or the store does not implement it.
- Breaking for strict consumers: the session object returned by login, refresh,
  `/elevate` and `/me` gains `elevatedUntil` and `elevatedAssurance`, null when
  no window is open.
- Add `StrongAuthenticationService.RequireCurrentAssuranceAsync(bool
  acceptElevation)`. The parameterless overload accepts the actor's elevation
  when the session check fails and throws that check's error otherwise. Factor
  management, login, revocation and `RedeemAsync` never accept an elevation.
- Add `IInteractiveSessionStore.ElevateSessionAsync` as a default interface
  method that throws `NotSupportedException`; `ElevateAsync` reports it as
  `Authentication.ElevationUnavailable`. `EfInteractiveSessionStore` implements
  it.
- Add a durable mail outbox. `AddFoundationMailOutbox<TContext>` persists mail
  in the caller's transaction (`IMailOutboxWriter.EnqueueAsync`) or in its own
  (`IMailOutbox.EnqueueAndSaveAsync`). `AddFoundationMailOutboxDispatcher<TContext>`
  claims due items with one conditional statement per row on SQLite,
  PostgreSQL and SQL Server, renders each item once and submits it through
  `IMailTransport` or `IConnectedMailTransport` with the same Message-ID on
  every attempt. It adds deduplication markers (never purged unless
  `MarkerRetention` is set), supersede keys, a back-off that doubles with
  jitter, a per-sender pause on a 429, an SMTP 421 or a Retry-After, the
  `IMailFailureClassifier`, `IMailOutboxRenderer` and `IMailOutboxObserver`
  extension points, `MaxObserverAttempts` (10 by default) and an opt-in
  `ResendUnknownOutcome`, off by default. Payloads are encrypted with the new
  `IBinarySecretProtector` and bound to the recipient, from and sender columns,
  so a row changed in the table reads as `PayloadUnreadable`.
  `IMailOutbox.ProbeKeyRingAsync` checks that stored payloads still decrypt.
- After submission starts, a verdict is kept only when the error is a
  `MailSubmissionException` whose failure is not `UnknownOutcome`, so `Retry`
  and `Fail` stand only for failures known to mean that nothing was sent. Any
  other error, a bare `OperationCanceledException` included, ends as
  `UnknownOutcome`, so a custom classifier cannot cause a resend. An invalid
  verdict is first replaced by the default classifier's verdict. A supersede that arrives between claim and submit stops the send,
  and a host stop during rendering releases the item unchanged.
- Add the delivery log: `IMailDeliveryLog` records one row per submission
  attempt (`Accepted`, `Failed` or `UnknownOutcome`), queries newest first and
  purges by age. `MailDeliveryLogConfiguration` and
  `MailOutboxMarkerConfiguration` take a `customize` hook and expose
  `TicksAsDateTimeOffset`, so an existing log or marker table can be mapped in
  place.
- Add opt-in redacted previews (`MailPreviewOptions`, `MailModelRedactor`,
  `IMailPreviewReader`), off by default. The dispatcher renders each accepted
  mail again with links and secret-named members masked, refuses the preview
  when a masked value or a token part of one still appears in it, and stores the
  result encrypted for `RetentionDays` (30 by default). A free-text member whose
  name matches no `SecretNameParts` entry is not masked.
- Add mail template layouts: `MailTemplateContent.LayoutKey` names a layout row
  of the same app, rendered around the template with `subject`, `text`, `body`
  and `data`. `LocalizedMailTemplates.ApplyLayoutAsync` wraps parts rendered
  elsewhere, and a host-registered `IMailLayoutImages` supplies a layout's fixed
  images. A null `TextSource` derives the text from the rendered HTML through
  `IMailTextDeriver`; `HtmlMailTextDeriver` is registered by
  `AddFabricatorsMail`, `AddFabricatorsConnectedMail`,
  `AddFoundationGraphSystemMail` and `AddFoundationGoogleSystemMail`. Packaged
  JSON accepts `layout`, and `text` is optional when `html` is present. Content
  without a layout and with a text source keeps its 0.23.0 revision.
- Add `PackagedMailTemplates.Combine(params PackagedMailTemplates[])`, which
  merges packages loaded from several assemblies or directories, such as one
  per module. It throws `InvalidDataException` when the same (app, key, locale)
  appears more than once, compared without case, or when the packages hold more
  than 16384 templates in total, and `ArgumentException` when no package is
  given.
- Add `MailSubmission.Transport`, `MailSubmissionException.Transport`,
  `MailSubmissionException.WithTransport` and `MailTransportNames` (`smtp`,
  `graph`, `gmail`). The SMTP, Microsoft Graph and Gmail adapters set the name
  on every submission and failure and keep the original stack trace.
- Add `IBinarySecretProtector`, implemented by `DataProtectionSecretProtector`,
  for byte payloads of at most 16 MiB, and `ILegacySecretReader` with
  `SecretProtectionOptions.LegacyReadPurposes`, which unprotects data stored
  under raw Data Protection purposes before a host adopted Foundation. The
  reader is registered only when the list is not empty, never protects and
  refuses purposes that start with `foundation.`.
- Behavior change: a missing template or layout throws
  `MailTemplateNotFoundException`, which derives from
  `InvalidOperationException`.
- Behavior change: `ScribanTemplateRenderer` reports a cancelled render as
  `OperationCanceledException` instead of Scriban's `ScriptAbortException`.
- Breaking: `MailTemplateContent.TextSource`, `MailTemplateRecord.TextSource`
  and `LocalizedMail.Revision` are now nullable; code built with warnings as
  errors gets CS8602 where it dereferences them.
- Schema change for mail: `mail_templates.TextSource` becomes nullable and
  `mail_templates` gains a nullable `LayoutKey` of at most 128 characters. Hosts
  that adopt the outbox add four tables through its configurations:
  `mail_outbox`, `mail_outbox_markers`, `mail_delivery_log` and
  `mail_previews`. Session elevation needs no schema change: the window lives in
  the protected session column, and sessions written by 0.23.x read without one.

### Upgrade to 0.24.0

- Schema: Foundation ships no migrations. Apply the updated
  `MailTemplateConfiguration` and generate a migration (on SQLite, EF rebuilds
  the table); to use the outbox, also apply `MailOutboxConfiguration`,
  `MailOutboxMarkerConfiguration`, `MailDeliveryLogConfiguration` and
  `MailPreviewConfiguration` before generating it. An existing delivery log or
  send-marker table can be mapped in place with the `customize` hooks instead.
- Mail templates: roll layouts and derived text out in two steps. A 0.23.0 node
  sends a layout template without its layout and fails on rows whose
  `TextSource` is null, so author no such rows until every node runs 0.24.0.
  Tests that assert the exact type `InvalidOperationException` for a missing
  template must expect `MailTemplateNotFoundException`. In a layout's HTML,
  print `subject`, `text` and `data.*` through `html.escape`; only `body` is
  printed raw.
- Mail outbox: it needs an `IBinarySecretProtector`, which
  `AddFoundationDataProtection` registers; the default renderer needs
  `AddFoundationMailTemplates`, and `AddFoundationMailOutboxDispatcher` requires
  `DefaultFrom`. The dispatcher never cancels a started submission, so set
  `HostOptions.ShutdownTimeout` to at least `SubmitTimeout` plus 30 seconds
  (the .NET default is 30 seconds and `SubmitTimeout` defaults to 60). Give
  the dispatcher its own connection pool, for example through a context type
  whose connection string has a distinct `Application Name`.
- Custom mail code: a transport that throws a bare `OperationCanceledException`
  to mean "not sent" must throw `MailSubmissionException(MailFailure.Unavailable)`
  instead, otherwise its timeouts end as `UnknownOutcome`, which is not resent
  by default. A custom classifier's `Fail` or `Retry` after submission started
  becomes `Unknown` unless the error is a known not-sent failure. A custom `IMailOutboxRenderer` must take every secret from the
  model it receives.
- Previews: masking covers links and members whose name contains a
  `SecretNameParts` entry; a token in a free-text member is neither masked nor
  searched for. Name secret members accordingly or add their names. The default
  `pin` part also matches names such as `Shipping`.
- Session elevation: clients that reject unknown fields must accept
  `elevatedUntil` and `elevatedAssurance`, and SPA interceptors should treat a
  400 from `/elevate` as a rejected proof, not an expired session. To enable
  elevation, set `SessionPolicy.ElevationLifetime` (5 minutes is a good start)
  once every node runs 0.24.0, since a 0.23.x node ignores the window, and copy
  `SessionState.Elevation` into the `AuthenticationActor` the host builds,
  keeping the session's own `AuthenticatedAt` and `Assurance`. After both steps
  every parameterless `RequireCurrentAssuranceAsync` call passes on an open
  window: host-owned owner-style actions, such as changing the email address,
  adding an administrator, changing payout details or transferring ownership,
  must call `RequireCurrentAssuranceAsync(false)` or redeem their own proof with
  `RedeemAsync`. Never authorize with `fabricators:elevated_until`. Custom
  `IInteractiveSessionStore` implementations keep compiling and report
  `ElevationUnavailable` until they implement `ElevateSessionAsync`.
- Guides: `docs/content/strong-authentication.md` ("Session elevation"),
  `docs/content/background-work.md` ("Persist before delivery", including "Read
  and map the delivery log" and "Store redacted previews"),
  `docs/content/mail-templates.md` ("Wrap mail in a layout", "Derive the text
  from HTML" and "Ship templates with the application") and
  `docs/secret-protection.md` ("Protect binary payloads" and "Read data
  protected before Foundation") and `docs/content/transactional-mail.md`
  ("List-Unsubscribe through Microsoft 365": Exchange Online drops
  `List-Unsubscribe-Post`, so one-click is unavailable through Graph).

## 0.23.0 (2026-11-19)

- Add `OutgoingMail.ListUnsubscribe` with `MailListUnsubscribe(Uri Url)`, an
  optional `MailTo` and `OneClick`. `MailMessageComposer.Create` writes the RFC
  2369 `List-Unsubscribe` header and, with `OneClick`, the RFC 8058
  `List-Unsubscribe-Post: List-Unsubscribe=One-Click` header, for SMTP,
  Microsoft Graph and Gmail. The URL must be absolute `https` without user info,
  at most 512 characters; `MailTo` is a bare mailbox of at most 320 characters,
  without a display name or query. An invalid value throws `ArgumentException`
  when the message is composed, before anything is sent. Whether a DKIM
  signature covers the headers depends on the sending provider.
- Add `PackagedMailTemplates.FromAssembly` and `FromFileProvider`, which load
  and validate mail templates shipped as JSON files (format 1, one file per app
  and locale, 1 to 64 files of at most 4 MiB with 1 to 256 templates each), and
  throw `InvalidDataException` on invalid content or when nothing matches. Add
  the read-only `PackagedMailTemplateStore`, registered with
  `AddFoundationPackagedMailTemplateStore`, which throws when an
  `IMailTemplateStore` is already registered.
- Add `EfMailTemplateStore.SyncAsync(templates, mode, now)`, returning
  `MailTemplateSyncResult(Added, Updated, Unchanged, Conflicted)`. Both modes
  add missing rows by (app, key, locale) in one `SaveChanges`.
  `MailTemplateSyncMode.InsertMissing` keeps every stored row, so edits made
  through `SaveAsync` survive; `ReplaceChanged` also replaces each row whose
  revision differs, edits included, with a conditional update that skips and
  counts as `Conflicted` a row a concurrent writer changed or deleted after the
  read. Rows absent from the package are kept, and running it again with the
  same package changes nothing.
- Behavior change: a second `AddFoundationMailTemplates` call throws
  `InvalidOperationException` before it registers anything. Before, both
  configure callbacks ran.
- Add `EfStrongAuthenticationStore.ProbeKeyRingAsync(sampleSize)`, returning
  `FactorKeyRingProbe(Sampled, Failed)`, with a sample size of 1 to 1000
  (`ArgumentOutOfRangeException` outside): it decrypts the first account
  payloads in key order, as the backfill does, and counts a payload that is not
  valid base64url as failed, so a host pointed at the wrong key directory is
  caught before it clears summaries it could not recompute.
- Behavior change: `ClearFactorSummariesAsync` decrypts each batch first and
  throws `InvalidOperationException`, with counts only in the message, without
  clearing anything when a payload fails or is not valid base64url, including in
  a run resumed from a saved key. The probe and the clear stream account rows,
  so only one protected payload is in memory at a time.
- Add `TranslationCatalogOptions` (`MaximumMessages` 5000, `MaximumKeyLength`
  256, `MaximumMessageLength` 16384, `MaximumCatalogLength` 1048576 and
  `MaximumComposedMessages` 5000, each under a fixed hard cap) and the
  `TranslationCatalogComposer.Compose(scope, app, tenant, options)` overload,
  which rejects out-of-range options with `ArgumentException`. The existing
  overload keeps the defaults, which are the previous limits (1,048,576 key plus
  value characters per catalog); pass options with a raised
  `MaximumCatalogLength` for larger catalogs.
- Add `IZonedClock` and `ZonedClock` in `Fabricators.Kernel.Common`: `Today`,
  `StartOfDay` and the exclusive `EndOfDay` in one time zone. A skipped midnight
  yields the first valid instant and a repeated midnight the earliest one; a
  fall-back that crosses midnight assigns the repeated tail to the next date.
  `StartOfDay(DateOnly.MinValue)` and `EndOfDay(DateOnly.MaxValue)` throw
  `ArgumentOutOfRangeException`. Add `AddFoundationZonedClock(ianaZoneId)` in
  `Fabricators.Kernel.AspNetCore`, which resolves the zone at registration,
  registers a singleton `IZonedClock` that request headers never move, adds
  `TimeProvider.System` when absent and throws `InvalidOperationException` when
  an `IZonedClock` is already registered. `AddFoundationPresentation` registers
  no clock.
- With `FoundationExceptionLogging.Redacted` or `None`, an exception thrown
  after the response started, or a failure of the Foundation handler itself, no
  longer reaches ASP.NET Core or Kestrel, which logged it in full
  (`ExceptionHandlerMiddleware` events 1 and 3, Kestrel event 13). Behavior
  change in those modes: such a request is aborted instead of rethrown, and its
  server span and request metric keep the status already sent; a handler failure
  answers an empty 500 with the `no-store` and `no-cache` headers. On both paths
  Foundation sets `error.type` to the exception type's full name on the request
  metric and server span and sets Error status on the span, never the message.
  Not covered: an `IExceptionHandler` the host registers, middleware before the
  handler, `OnStarting` and `OnCompleted` callbacks and OpenTelemetry
  `RecordException`; the observability guide has a Serilog filter for them.
  `Full` is unchanged.
- No schema change.

### Upgrade to 0.23.0

- Mail templates: call `AddFoundationMailTemplates` once; a second call now
  throws at startup. Sync with `InsertMissing` to keep edits made through
  `SaveAsync`; use `ReplaceChanged` only for keys the package owns, since it
  overwrites those edits. Register one template store:
  `AddFoundationPackagedMailTemplateStore` after `AddFoundationMailTemplateStore`
  throws, and the reverse order silently keeps the packaged store.
- Strong authentication: before `ClearFactorSummariesAsync`, run
  `ProbeKeyRingAsync` and stop unless `Failed` is 0. Then clear until it returns
  null, backfill with a batch size of 100 until `BackfillFactorSummariesAsync`
  returns 0 and confirm that
  `CountPendingFactorSummariesAsync` returns 0. A clear that hits an undecryptable
  payload now throws instead of clearing.
- Errors: with `Redacted` or `None`, an exception after the response started
  aborts the request instead of being rethrown, the span and metric keep the
  status already sent, and a handler failure answers an empty 500. Alerts that
  relied on the ASP.NET Core or Kestrel error log for these requests must use
  the `error.type` tag on the request metric or span, or the Foundation Error
  log in `Redacted`; `None` logs nothing.
- Guides: `docs/content/transactional-mail.md` ("Add a List-Unsubscribe
  header"), `docs/content/mail-templates.md` ("Ship templates with the
  application"), `docs/content/strong-authentication.md` ("Read factor
  summaries in bulk"), `docs/content/presentation-localization.md` ("Catalog
  bounds" and "Calendar days in a zone") and `docs/content/observability.md`
  ("Correlate requests").

## 0.22.1 (2026-11-19)

- Add `UseFoundationExceptionHandler(FoundationExceptionHandlerOptions)` with
  `FoundationExceptionLogging.Full` (the default, unchanged), `Redacted` and
  `None`. `Redacted` logs an Error whose message carries only the exception and
  inner exception types, including aggregate inner exceptions, the `traceId` and
  their stack traces, never a message; ambient logging scopes such as the
  request path still apply. With `None` neither the ASP.NET Core handler nor
  Foundation logs it. Both suppress the ASP.NET Core exception handler log, its
  `HandledException` diagnostic event and the `error.type` request metric tag.
  An exception thrown after the response started, or by the handler itself, is
  still logged in full by ASP.NET Core. The response is unchanged in every mode.
- Fix `UseFoundationExceptionHandler`, including the parameterless overload,
  rethrowing a 404 it wrote for an `IClientErrorException` such as a NotFound
  error when the response body is buffered; ASP.NET Core also logged the
  exception in full. It now answers with the 404 envelope.
- Add `EfStrongAuthenticationStore.CountPendingFactorSummariesAsync`, the number
  of `authentication_accounts` rows with an empty factor summary column, and
  `ClearFactorSummariesAsync(afterKey, batchSize)`, which empties summaries in
  key-ordered batches of 1 to 1000 rows and returns the key to continue from, or
  null when done. A 0.21.x node still writing can insert rows without a summary
  after `BackfillFactorSummariesAsync` returned 0, and leaves filled summaries
  stale when it rewrites a payload: finish the rollout first, clear once with
  `string? key = null; do { key = await store.ClearFactorSummariesAsync(key,
  500, ct); } while (key is not null);`, run the backfill until it returns 0,
  then confirm the count is 0. A count of 0 means no row lacks a summary; only
  the clear and backfill after the rollout make every value correct. The
  backfill now also fills rows where only some summary columns are empty, and
  its 0 no longer claims completion.

## 0.22.0 (2026-11-19)

- Add `AuthenticationCommit.ActorKey` and a nullable `ActorKey` column on
  `authentication_audit`, the opaque key of the operator or service behind a
  trusted operation. `ResetFactorsAsync` requires it;
  `InteractiveSessionService.LiftRestrictionAsync` takes an optional `actorKey`;
  `IInteractiveSessionStore.InvalidateSubjectAsync` gains an overload with an
  `actorKey`, a default interface method that throws `NotSupportedException` in
  custom stores, while the existing overload keeps writing null. Every other
  operation, including self-service commits, leaves the column null unless the
  host sets it on its own commit. The key is 1 to 128 ASCII letters, digits,
  `.`, `_`, `:` or `-`; keys with `@` or spaces, such as email addresses, are
  rejected. Schema change: generate a migration for the new nullable column (see
  "Upgrade to 0.22.0" below).
- Add `StrongAuthenticationService.ResetFactorsAsync(subject, eventId, scope,
  actorKey)` and `IStrongAuthenticationStore.ResetFactorsAsync` for trusted
  operator resets without an actor session. One CAS commit removes the scoped
  TOTP, passkeys and recovery codes, bumps `CredentialVersion` and
  `SecurityVersion` once, clears completions and writes a single
  `Authentication.FactorsReset` audit with the actor key. A repeated event ID is
  a no-op that returns false. A subject without stored state is also a no-op
  that returns false and writes nothing, so a mistyped user ID creates no
  account state. Custom stores keep compiling through a default interface
  method that throws `NotSupportedException`.
- Add `IStrongAuthenticationStore.ReadFactorSummariesAsync(authority, userIds)`,
  returning `HasTotp`, `PasskeyCount`, `HasRecovery` and `CredentialVersion` for
  up to 500 distinct users in one query, without decrypting account payloads.
  Schema change: four nullable summary columns on `authentication_accounts`,
  kept in step by every account write; run the new
  `EfStrongAuthenticationStore.BackfillFactorSummariesAsync` after migrating,
  otherwise rows untouched since 0.21.x are decrypted on read. Custom stores keep
  compiling through a default interface method that throws
  `NotSupportedException`.
- Add restricted sessions: `SessionPrincipal.Restriction` (`SetupRequired` or
  `EnrollmentOnly`, maximum lifetime 1 minute to 1 day) caps the session's
  absolute expiry at login and persists the restriction, exposed as
  `SessionState.Restriction`. The FoundationSession handler rejects restricted
  sessions with 403 `Authentication.SessionRestricted` on every endpoint that
  does not opt in with `AllowRestrictedSession`, whatever its policy; `/me` opts
  in. `RequireUnrestrictedSession()` denies them inside allowed groups. Refresh
  keeps the restriction and the capped expiry; only
  `InteractiveSessionService.LiftRestrictionAsync` removes it. New default
  interface member `IInteractiveSessionStore.LiftSessionRestrictionAsync`. No
  schema change.
- Breaking for strict consumers: the session object returned by `/me`, login and
  refresh gains a `restriction` member, null for an unrestricted session.
- Breaking: the new `authentication_audit.ActorKey` column and the factor
  summary columns on `authentication_accounts` are mapped on existing entities,
  so 0.22.0 fails against a database that has not been migrated. Apply the
  migration before deploying; see "Upgrade to 0.22.0" below.
- Add `PermissionOwnerRouter`, an `IPermissionAuthorizer` that sends each request
  only to the authorizer registered for the permission's exact `Owner` and denies
  owners without one, with `AddFoundationPermissionOwner<T>(owner)` and the
  explicit opt-in `AddFoundationPermissionFallback<T>()`. A dedicated owner's
  decision is final. Duplicate owners, a second fallback or a plain
  `IPermissionAuthorizer` next to the router fail at startup. The authorization
  guide now recommends one grants-as-data authorizer for most products and
  distinct IDs for grades such as read and edit.
- Add `AddFoundationGraphSystemMail`, an app-only Microsoft Graph
  `IMailTransport` bound to one mailbox, as an alternative to SMTP for system
  mail. `From` must be in `AllowedSenders`, otherwise the send fails before any
  network call. `GraphApplicationTokenSource` acquires Entra ID
  client-credentials tokens with a PS256 or RS256 certificate assertion
  (`x5t#S256`) or a client secret, caches them, refreshes single-flight in the
  background before expiry, keeps an unexpired token when a refresh fails and
  honours Retry-After without calling the token endpoint. The authority is fixed
  to `login.microsoftonline.com` and the tenant must be a GUID or domain.
- Breaking: `AddFabricatorsMail`, `AddFoundationGraphSystemMail` and
  `AddFoundationGoogleSystemMail` throw `InvalidOperationException` when a
  non-keyed `IMailTransport` is already registered, whatever the call order. Before, a
  host that kept `AddFabricatorsMail` next to another transport silently sent
  through whichever registration came last. A host that registers its own
  `IMailTransport` before `AddFabricatorsMail`, or calls it twice, now fails at
  startup.
- Add `OutgoingMail.InlineImages` for PNG, JPEG and GIF parts referenced as `cid:`
  from the HTML body and sent as `multipart/related` with inline disposition
  through SMTP, Gmail and Graph. Content-IDs, media types, signatures, count
  (10), size (1 MiB each, 4 MiB total) and references are validated before any
  token or network call; an unreferenced image is rejected. The 4 MiB total
  fits within the default 10 MiB MIME budget of SMTP and Gmail. On Graph, the
  4,000,000-byte request carries the MIME base64-encoded again, so only about
  2.1 MiB of raw images fit, less the bodies and headers; see
  `docs/connected-mail.md`, "Inline images".
- Add `MailSubmissionException.ProviderErrorCode`, filled with a bounded Graph
  `error.code` or OAuth `error` value for 4xx results. `GraphMailTransport` now
  shares its `sendMail` code with the new sender. Behavior change for both: Graph
  503, name resolution and TLS handshake failures are now `Unavailable` instead of
  `UnknownOutcome`. A 504 deliberately stays `UnknownOutcome`, not transient,
  because Graph may already have accepted the message.
- Behavior change: `AllowedSenders`, for connections and the system sender,
  compares the full parsed address ignoring case instead of ordinally, and a From
  or recipient with an obsolete source route is rejected. Display names and
  Reply-To are not checked.
- Add `Fabricators.Mailing.Google` with `AddFoundationGoogleSystemMail`, an
  app-only Gmail API `IMailTransport` bound to one Google Workspace mailbox, with
  the same `AllowedSenders` check before any network call.
  `GoogleServiceAccountTokenSource` requests `gmail.send` tokens for that
  mailbox with an RS256 JWT bearer grant (RFC 7523) signed by a service-account
  key that the host passes as PEM or as JSON key text, and caches them like the
  Graph token source. The token and Gmail hosts are fixed. Messages are uploaded
  as CRLF `message/rfc822` MIME within the host MIME budget and the 35 MiB Gmail
  limit; statuses map like Graph `sendMail`, with a bounded Gmail `reason` or
  `status` as `ProviderErrorCode`, except that a 403 with a
  `userRateLimitExceeded`, `rateLimitExceeded` or `dailyLimitExceeded` reason is
  `Throttled`.
- Add `MailTokenCache<TToken>` to `Fabricators.Mailing`, the single-flight token
  cache now shared by the Graph and Google token sources.
- Add `MailSubmission.ProviderMessageId`, set to the Gmail message `id` when
  Gmail returns one.
- Add the guide "Send transactional mail from Microsoft 365 or Google
  Workspace": why relayed mail fails SPF, DKIM and DMARC, DNS setup, the Entra,
  Exchange RBAC and Google domain-wide delegation steps, header checks and the
  common `MailFailure` causes. The guide and the connected mail page document
  Microsoft 365 in two modes: restricted to one mailbox with RBAC for
  Applications (recommended), or tenant-wide `Mail.Send` with admin consent, and
  how to move from the second to the first.
- Add request correlation. Every Foundation error body carries a top-level
  `traceId`: `ToApiResult` failures including validation, API key challenge and
  forbid, antiforgery, session, credential, OIDC and presentation rejections. The
  value is the 32-hex W3C trace id of the current activity, or
  `HttpContext.TraceIdentifier` when there is none. `ResultEnvelope<T>.TraceId`
  is a new init property, omitted when null. Add `UseFoundationExceptionHandler`,
  which answers unhandled exceptions with a 500 `General.Unexpected` envelope
  carrying `traceId` and no exception detail. An exception that implements the
  new `IClientErrorException` with a non-null `ClientError` gets that error and
  its status instead. `StrongAuthenticationException` does so only for two
  codes, wherever they are thrown: 403 `Authentication.SessionRestricted`, for
  example from `SessionIdentity.RequireUnrestricted`, and 401
  `Authentication.StepUpRequired`, as on the session endpoints; its other codes
  stay 500.
- Behavior change: `X-Fabricators-TraceId` is now set on every response of a
  host that calls `AddFabricatorsHttpDiagnostics` or
  `UseFabricatorsRequestDiagnostics`, including denied disclosure and cacheable
  responses. Server-Timing and the timing JSON header stay gated. Each request
  also opens a log scope with `TraceId`.
- Breaking: `AddFabricatorsHttpDiagnostics` now registers
  `AddFoundationRequestCorrelation`, which replaces the ASP.NET Core hosting
  `DistributedContextPropagator`. `RequestCorrelationOptions.IncomingTraceContext`
  defaults to `None`, so incoming trace context no longer continues a trace. For
  an untrusted caller Foundation removes `traceparent`, `tracestate`, `baggage`,
  `Correlation-Context`, `Request-Id` and every header the current
  OpenTelemetry default propagator reads, so code that relied on any of them,
  such as legacy `Request-Id` correlation, no longer sees it. A BFF or proxy
  that forwards its own trace must be trusted with `Trusted` and
  `TrustedNetworks` (CIDR, matched against the TCP peer) or
  `TrustedClientSecret` (sent in `X-Fabricators-Trace-Secret` and removed from
  the request). `Any` restores the previous behavior. `RecordUntrustedParent`
  links a dropped parent to the new root span.
- Breaking: startup fails when another `DistributedContextPropagator` replaces
  Foundation's, for example one registered after
  `AddFoundationRequestCorrelation`, unless `IncomingTraceContext` is `Any`.
- Breaking for strict consumers: `ToApiResult` failures return a Foundation
  `IResult` instead of `JsonHttpResult<ResultEnvelope<T>>`; status and envelope
  stay reachable through `IStatusCodeHttpResult` and `IValueHttpResult`. Every
  `code` or `error` body gains `traceId`, so exact-match parsers must accept the
  extra member. `ResultEnvelope<T>` equality includes `TraceId`.
  `AddFoundationRequestCorrelation` registers `IHttpContextAccessor`. New public
  API: `FoundationTraceId` (`FieldName`, `HeaderName`, `Get`, `Pin`),
  `UseFoundationExceptionHandler`, `RequestCorrelationOptions` and
  `TraceContextTrust`.
- Add `OneTimeIntentService` with the `IOneTimeIntentStore` port and the
  `EfOneTimeIntentStore` adapter for single-use emailed links such as recovery,
  magic login and security reset. Tokens are a 22-character selector and a
  256-bit secret; only a SHA-256 digest is stored and compared in constant time.
  Consumption is one conditional update on PostgreSQL and SQLite, bound to the
  purpose and the product's credential version, with an optional `FinishAsync`
  second phase. Schema change: apply `OneTimeIntentConfiguration` and generate a
  migration for the new `one_time_intents` table.
- Add `IActionLimiter` and `EfActionLimiter` for durable sliding-window limits
  such as recovery mails per address or resets per actor. Acquisition needs a
  transaction on the limiter's context, locks one row per key in key-digest
  order so concurrent calls cannot deadlock, records all keys or none and
  returns a `RetryAfterError` (`ActionLimit.Exceeded`) with the longest wait.
  For Foundation-owned actions, such as one-time intents, factor resets and
  sessions, and for mail sends, acquire the limit, commit, then call the store
  or send: those open their own connections, which waits on the limiter's lock
  on SQLite and is not atomic with it on PostgreSQL. Keep acquisition and action
  in one transaction only for host-owned writes on the same context. Calls take
  1 to 8 keys with bounded names, partitions, windows and maximums; partitions
  are stored only inside an HMAC-SHA256 row key under the required
  `ActionLimiterOptions.PartitionKey` host secret (at least 32 bytes, validated
  on start). No hand-written SQL: rows are locked with `ExecuteUpdate` and
  missing rows are inserted inside a savepoint, so any relational provider with
  savepoints works; SQLite and PostgreSQL run in tests and SQL Server DDL is
  checked. `AddFoundationActionLimiter<TContext>` registers the scoped
  `EfActionLimiter<TContext>`, so a cleanup job can resolve it for
  `PurgeAsync`, and `IActionLimiter` as the same instance. Schema change: apply
  `ActionLimitConfiguration` and generate a migration for the new
  `action_limits` table.
- Add localized database mail templates: `MailTemplateContent`,
  `IMailTemplateStore` with the `EfMailTemplateStore` adapter in
  `Fabricators.Infrastructure`, `MailTemplateLocales` and
  `LocalizedMailTemplates`, registered with `AddFoundationMailTemplates`. Rows
  are keyed by app, key and locale; the revision is a SHA-256 of the content set
  by the store. A mandatory allowlist bounds every lookup, the fallback chain is
  the requested tag, its parents and the default, and rendering goes through
  `ITemplateRenderer` into `OutgoingMail`, including CID inline images. There is
  no lookup cache.
- The mail template store is provider-neutral: SQLite and PostgreSQL run in
  tests, and SQL Server DDL and commands are checked without a live server.
  Schema change: apply `MailTemplateConfiguration` and generate a migration for
  the new `mail_templates` table.
- Add source check FAB0002: packages under `src/` must not contain
  hand-written SQL (`FromSql*`, `ExecuteSql*`, `SqlQuery*`, command text or
  provider command types), nor SQL text in model APIs (`ToSqlQuery`,
  `HasCheckConstraint`, `ToFunction`, `HasDefaultValueSql`,
  `HasComputedColumnSql`, and `HasFilter` other than `HasFilter(null)`). See
  `docs/engineering/persistence-rules.md`.

### Upgrade to 0.22.0

- Schema: apply the updated configurations, generate a migration in the
  consuming context and apply it before deploying the new packages. Every change
  is additive:
  - `authentication_audit.ActorKey`, a nullable string of at most 128
    characters;
  - `authentication_accounts.HasTotp`, `PasskeyCount`, `HasRecovery` and
    `CredentialVersion`, nullable. After the migration, call
    `EfStrongAuthenticationStore.BackfillFactorSummariesAsync(batchSize)` in a
    loop until it returns 0;
  - the `one_time_intents` table from `OneTimeIntentConfiguration`, the
    `action_limits` table from `ActionLimitConfiguration` and the
    `mail_templates` table from `MailTemplateConfiguration`, for hosts that
    adopt those features.
- Rollout: a 0.21.x node still running rewrites account payloads without the
  summary columns, so summaries can be stale until an upgraded node writes that
  account again; finish the rollout before relying on them. Sessions created by
  0.21.x read as unrestricted, and an older node ignores the restriction: issue
  restricted sessions only once every node runs 0.22.0.
- Trace context: incoming `traceparent` is dropped by default
  (`IncomingTraceContext = None`). In a setup where a BFF such as
  SvelteKit mints its own `traceparent` in front of the API, trust the BFF:
  `Trusted` with `TrustedClientSecret` when the BFF shares an ingress with
  public traffic (keep its header name distinct from `X-Bff-Secret`), or
  `TrustedNetworks` when only the BFF can reach the API. Remove any other
  `DistributedContextPropagator` registration, or startup fails unless the mode
  is `Any`.
- Errors: call `app.UseFoundationExceptionHandler()` first in the pipeline so
  unhandled exceptions return the envelope with `traceId`, and restricted or
  step-up guard failures return 403 or 401 instead of 500.
- Mail: register exactly one of `AddFabricatorsMail`,
  `AddFoundationGraphSystemMail` or `AddFoundationGoogleSystemMail`. When moving
  system mail to Microsoft 365 or Google Workspace, remove `AddFabricatorsMail`;
  a second registration now throws.
- Guides: `docs/content/strong-authentication.md`,
  `docs/content/observability.md` ("Trust incoming trace context"),
  `docs/content/transactional-mail.md`, `docs/connected-mail.md`,
  `docs/content/one-time-intents.md`, `docs/content/action-limits.md` and
  `docs/content/mail-templates.md`.

## 0.21.4 (2026-11-18)

- Require web and runtime OIDC ID tokens to carry a signature segment with an
  allowed algorithm (RS256 for the fixed profiles, the definition's
  `ValidAlgorithms` at runtime), which the handler then verifies; `azp` equal to
  the client ID when they have several audiences; and a well-formed payload
  without duplicate members, non-string `sub`, `iss`, `nonce` or `azp`, or
  non-numeric `exp`, `iat` or `nbf`, as native tokens already do. Web and
  runtime accept fractional timestamps; native tokens still require integers. The
  runtime OIDC handler also rejects callbacks carrying `id_token` or
  `access_token`, like the fixed profiles. The code-flow handler previously
  accepted an unsigned ID token from the token endpoint. Behavior change: an IdP
  sending such tokens is now rejected before the intent is consumed.

## 0.21.3 (2026-11-18)

- Close `MapFabricatorsRealtime` connections when the ticket's `ExpiresUtc`
  passes, for any scheme that sets it: FoundationSession access tokens (new
  `SessionState.TokenExpiresAt`, set by the EF store), JwtBearer `exp` and
  cookies, which keep the expiry seen at connect even when sliding. Behavior
  change: sockets that stayed open past expiry now close; clients reconnect
  with fresh credentials. Revocation is not immediate. Custom session stores
  that leave the property unset keep the previous behavior.
- Require `azp` on native OIDC ID tokens whenever the client profile configures
  `ValidAuthorizedParties`. Behavior change: a single-audience token without
  `azp` is now rejected for such profiles; profiles with an empty list, such as
  typical Apple setups, are unchanged.

## 0.21.2 (2026-11-18)

- Expose optional signed `xms_edov` and `is_private_email` ID token claims as
  `EmailDomainOwnerVerified` and `IsPrivateEmail` on web, native and runtime OIDC
  identities. Absent claims stay null; malformed or duplicate values reject login
  before the intent is consumed. `EmailVerified` and constructors are unchanged.
  A provider that sends these claims in another shape (for example `"True"`, a
  number or an array) is now rejected, so logins accepted in 0.21.1 can fail;
  this mainly affects custom runtime OIDC issuers.

## 0.21.1 (2026-11-18)

- Accept explicit Microsoft `common`, `organizations` and `consumers` profiles
  using official issuer and signing-key issuer validation, with strict signed
  tenant/issuer binding and unchanged single-directory defaults.
- Support multiple explicitly allowlisted public frontend/BFF origins with an
  authenticated origin resolver and per-flow protected origin binding. Reject
  cross-origin callbacks before credential retrieval or token exchange.
- Expose reusable closed HTTP policies and clients for SSRF protection and exact
  endpoint pinning; use the same implementation for runtime provider requests.
- Document existing identity-key adapters and BFF forwarding of intent,
  correlation and nonce cookies without requiring product data migration.

## 0.21.0 (2026-11-18)

- Add generic OIDC and OAuth code-flow drivers with startup or per-tenant runtime
  provider definitions, revision-scoped credentials and consumer-owned durable
  one-use intents and atomic admission/completion. Keep existing providers and
  native APIs unchanged.
- Bind flows to tenant/provider/client namespace/revision and effective host
  policy; isolate bounded public-metadata caches and request-local handlers.
  Recheck enabled configuration before network, secrets and completion.
- Add approved OAuth identity readers, exact scope overrides and optional profile
  data without invented email verification, provider freshness or local MFA.
  Support confidential-client secret POST/Basic and authenticated BFF callbacks.
- Pin OAuth authorization/token/self-profile endpoints to trusted host policy,
  preventing same-origin public-profile substitution. Include driver identity in
  stable account bindings, independently of credential-rotation revisions.
- Restrict outbound destinations by role, validate discovery issuer/endpoints,
  block private DNS/socket destinations unless host-approved, and reject redirects
  and oversized responses. Suppress sensitive framework protocol logs.

## 0.20.0 (2026-11-17)

- Allow an explicit OIDC scope list per provider, replacing the unchanged
  `openid email` defaults. Validate bounded OAuth scope tokens and require
  `openid` for every supported provider and login purpose.
- Expose optional signed `name` and HTTPS `picture` claims as `DisplayName` and
  `PictureUrl` in web and native completion. Never fetch provider pictures or
  use profile data as linking, authorization or MFA evidence.

## 0.19.0 (2026-11-17)

- Add opt-in native OIDC challenges/token exchange with explicit per-client
  audience/authorized-party lists and raw/SHA-256-hex nonce policies. Reuse durable
  one-use intents and current product login/link/reauthentication completion.
- Add authenticated BFF transport with a fixed public origin/prefix, public
  callbacks and cookie-free native completion; retain strict web code flow.
- G-01: add explicit request-zone DateTimeOffset JSON output and a reusable strict
  converter. Preserve existing offset/UTC-only policies when not opted in.
- G-03: document authentication-before-presentation ordering and add an optional
  runtime guard. Anonymous hosts retain their existing middleware default.
- G-04 (improvement): separate timestamp and number configuration. Date-only
  adoption can preserve the consumer's existing quoted-number handling.
- G-05: expose HTTP-request presence, opt-in missing-request rejection and an
  ITimeZoneContext adapter over the same presentation snapshot. HTTP-zone JSON
  rejects missing request/middleware; jobs must explicitly select preferences.
- G-06: document EF UTC-kind mapping and DateTimeOffset response contracts;
  DateTime output validation and UTC-only DateTime serialization are unchanged.
- G-07: document private caching for user-derived preferences and cache keys based
  on the effective locale/timezone, rather than assuming Vary isolates users.
- G-08: explicit non-strict overrides now fall back for malformed values too,
  with safe debug logging and fallback flags. Strict defaults remain unchanged.
- Start package publication only after exact-commit main CI succeeds. Tag-first
  runs defer to CI completion without polling or holding a publishing runner.

## 0.18.0 (2026-11-17)

- Add an opt-in module-facing shared DbContext factory and ordered immutable model
  compositions with revision/variant fingerprints and design-time-aware EF keys.
- Add independent presentation response-header/Vary controls and a trusted error
  response callback with sanitized metadata, preserving current defaults and strict
  malformed-input rejection. Preserve application headers when emission is disabled.
- Preserve explicit DateTimeOffset response offsets while keeping strict UTC-normalized
  input. Add an explicit UTC-only JSON output policy and document the unchanged UTC-kind
  requirement for DateTime output, including EF-loaded Unspecified values.
- Keep host pagination parsing, normalization, defaults and HTTP mapping consumer-owned;
  no pagination contract changes or automatic request-zone conversion are introduced.

## 0.17.0 (2026-11-17)

- Make trusted template rendering budgets independently configurable without the
  former fixed upper ceilings. Replace the fixed text/HTML body ceiling with
  exact MIME byte budgets for SMTP and Graph, optionally tightened per connection.
- Enforce SMTP's advertised SIZE before the envelope and Graph's write-request
  ceiling including Base64 expansion. Report MessageTooLarge with safe size
  metadata; never split, truncate, queue, retry or pace submissions automatically.
- Clarify that campaigns, consent/unsubscribe content, mailing lists, durable
  queues and pacing belong to consuming applications.

## 0.16.0 (2026-11-17)

- Check optional diagnostic disclosure quietly against current product permissions,
  without authorization-failure noise on ordinary responses. Keep real endpoint
  denial logging and preserve application caching by omitting private diagnostic
  headers on cacheable/revalidating responses.
- Retain EF command failures and ASP.NET hosting errors, including startup
  exceptions. Keep successful SQL and raw request events suppressed by default;
  expose an explicit raw-request logging opt-in.
- Resolve parent-language overrides consistently, add recorded non-strict fallback
  and opt-in system-resolvable timezones, including canonical case-insensitive
  zone lookup. Malformed overrides remain invalid in either mode.
- Separate bounded template source/model/output/loop budgets and support larger
  digest models by default. Add all-or-nothing digest composition that splits
  model/output budget failures into numbered parts without sending or truncation.
- Preserve safe SMTP TLS/socket/protocol diagnostics through submission and
  connection verification, without raw server replies or credential-bearing
  inner exceptions. Subject cleanup remains a consumer responsibility.

## 0.15.0 (2026-11-17)

- Add explicit same-identity OIDC reauthentication with fresh signed auth_time,
  opt-in provider capability and live product admission/completion ports. Add
  primary StepUp proofs and policy-admitted TOTP/passkey freshness renewal from
  existing sessions, preserving session families and rejecting assurance downgrade.
- Recheck current maximum authentication age when redeeming proofs. Require an
  explicit existing-session policy for stale-primary passkey/TOTP step-up; reject
  Local-kind DateTime in the legacy stored-UTC presentation helper instead of
  silently re-tagging wall-clock time.
- Supply explicit invariant process/JSON defaults, UTC instant normalization,
  offset-qualified timestamp input and strict JSON numbers. Keep business dates
  and presentation cultures explicit and separate from technical contracts.
- Add scoped locale/timezone negotiation and explicit display formatting without
  changing technical culture. Supply runtime app catalog ports and immutable,
  namespace/revision-bound composition with optional tenant overrides.
- Add shared one-based page, half-open positional range and cursor pagination
  contracts, endpoint policies, strict optional HTTP query parsing and bounded
  look-ahead result builders with optional long totals. Keep legacy PagedResult
  wire compatibility and the pure Kernel free of EF/ASP.NET dependencies.
- Document existing confirmation wire contracts versus product-owned
  challenge enforcement, and assess combinable typed-resource confirmation and
  recent authentication without claiming a generic implementation.

- Generate and verify the full documentation bundle only in the macOS CI job,
  retaining it as a commit-bound workflow artifact. Keep documentation unit tests
  and installed-tool startup checks on Windows/Linux without repeated full exports.

## 0.14.0 (2026-11-16)

- Add provider-neutral permission definitions/catalog, trusted actor/resource
  binding and current authorization ports, with optional ASP.NET requirements.
  Missing adapters and unknown capabilities deny; roles and assignments remain
  product-owned. Start with the Foundation diagnostic disclosure capability.
- Require explicit environment enablement and current permission through
  `UseFoundationRequestDiagnostics`. Disable implicit Development timing in the
  low-level middleware and mark disclosed timing responses as non-cacheable.
- Require successful main CI for the exact tagged commit before publication.
  Publish now restores/builds/packs without repeating formatting, tests or
  independent consumer checks; manual runs also require a matching release tag.

## 0.13.0 (2026-11-16)

- Capture response-start timing totals and phases from one monotonic instant
  before asynchronous disclosure checks. Require a separate opt-in for passwords
  or OAuth credentials on every unencrypted SMTP connection, including loopback.
- Add explicit trusted-relay plaintext SMTP, while keeping mandatory TLS defaults,
  and classify standalone SMTP failures without exposing raw MailKit replies.
- Add template-owned HTML escaping as an explicit rendering mode, named timing
  phases with policy-gated JSON adaptation, configurable OpenAPI routes/filter
  registration, classic worker observability and a configurable console sink.
- Keep legacy encrypted-record and template migrations product-owned; Foundation
  does not add legacy cryptographic profiles or decryption fallback.
- Add provider-neutral scoped secret protection and optional Data Protection/EF
  key-ring adapters. Require explicit persistence and certificate-protected keys
  by default, with retained certificates for planned rotation.
- Add SMTP connection verification without submitting mail, including a separate
  verification capability, runtime settings resolution and shared TLS/auth logic.
  Recheck connection authority before credential resolution and before network I/O.
- Enable NuGet package caching in Foundation CI and Publish; independent package
  consumers keep their isolated package caches and local freshly packed feed.

## 0.12.0 (2026-11-16)

- Add per-SMTP-connection strict, revocation-only relaxation and explicit insecure
  certificate policies for development/internal hosts. Required TLS remains in
  force; connected mail preserves the trusted profile's selection.
- Keep the .NET/EF baseline on 10 by product decision: SDK 10.0.404 and Microsoft
  libraries 10.0.15. Refresh stable dependency pins and lockfiles, including
  MailKit/MimeKit 5, Swashbuckle 11, OpenTelemetry 1.21 and CSharpier 1.4.
- Cache bounded parsed Scriban templates privately per process, with configurable
  capacity/lifetime and local stampede protection; isolate every rendering context.
- Cache approved-assembly handler/endpoint metadata with weak assembly keys and
  module ordering per composed host. Reject ambiguous handlers and invalid module
  names; keep raw exception messages and objects out of handler logs.
- Add `AddFoundationHandlers` for command and query handlers from approved
  assemblies, with optional validation and logging decorators for all three
  handler shapes. Validation failures are `ValidationError` entries of
  `ErrorType.Validation`. Repeated calls never decorate a handler twice.
- Add `IEndpoint`, `AddEndpoints(approvedAssemblies)` and `MapEndpoints()` to
  `Fabricators.Kernel.AspNetCore`; endpoints map onto the app or a route group.
- Add `ModuleOrder.Sort`, `AddModules` and `MapModules`: modules run in
  dependency order; an unknown or cyclic dependency or a duplicate module name
  fails startup.
- Add `IModuleModel` and `ModelBuilder.ApplyModuleModels` to
  `Fabricators.Infrastructure` so modules contribute to a shared EF model.

## 0.11.0 (2026-11-16)

- Separate fresh-session admission (`LoginRequiredAssurance`) from ongoing session
  and refresh policy, so enabling MFA can require stronger new logins while preserving
  already established sessions.
- Add explicit degraded recovery-session admission (`AllowRecoverySessions`), with
  sensitive-operation restrictions remaining the product's responsibility.
- Add PostgreSQL and policy tests for stronger new-login requirements, established
  session/refresh retention and explicitly authorized recovery assurance.

## 0.10.0 (2026-11-16)

- Add personal user API tokens and confidential machine client credentials, distinct
  from interactive sessions and legacy consumer API keys.
- Add a bounded client-credentials exchange, scoped bearer authentication and current
  owner/parent admission, expiry and revocation through product-owned durable stores.
- Add per-credential IPv4/IPv6/CIDR policies enforced on exchange and every protected
  request, with explicit direct-socket or authenticated-BFF address provenance.
- Add credential/network/HTTP conformance and packaged-consumer checks; include
  cross-platform TLS and lifecycle fixture corrections from the preceding increment.

## 0.9.0 (2026-11-16)

- Add an optional maintained OIDC code-flow bridge and Google, Apple and explicit
  Microsoft directory profiles, without product users, linking or automatic sessions.
- Require durable, browser-bound one-use intents and product-owned completion;
  discard provider tokens and keep OIDC identity separate from local MFA assurance.
- Add short-lived Apple ES256 client-secret signing from runtime-owned keys.
- Add controlled HTTPS discovery/token/signature and adversarial callback fixtures.

## 0.8.0 (2026-11-15)

- Add provider-neutral mail connections, runtime token leases and future mailbox
  reading contracts without a reader, synchronization worker or attachment fetch.
- Add shared MIME/dispatch and a separate scoped Microsoft Graph adapter; retain
  legacy SMTP APIs and add connected SMTP password/XOAUTH2 with current admission.
- Add optional Cc/Bcc/reply/thread data without changing existing constructors;
  redact mail/token state and classify uncertain sends without automatic retries.
- Add loopback HTTP/SMTP conformance and independent packaged-consumer coverage.

## 0.7.1 (2026-11-15)

- Preserve established sessions during routine factor enrollment/removal and
  recovery-code regeneration. Fence pending challenges/completions with a separate
  credential revision; global factor-change revocation is an explicit host policy.
- Add authenticated other-session revocation, preserving the caller's family and
  refresh credentials while fencing pending proofs. Enforce host-selected
  assurance, freshness and individual/other/global revocation permissions.
- Add opt-in encrypted login information: observed user agent/server-resolved IP,
  client device/version labels and consent-declared, unverified GPS coordinates.
  No capture is enabled by default and none of these fields establish identity.
- Add an additive nullable metadata mapping with EF-generated populated 0.7.0
  upgrade/rollback tests. Existing live sessions remain usable after migration.
- Upgrade from 0.7.0: generate a migration in the consuming context for one
  nullable string column, `ProtectedLoginInformation` on `interactive_sessions`
  (maximum length 16384), and apply it before deploying the new mapping; no
  session or token rewrite or data backfill is needed. `CredentialVersion` lives
  inside the protected account JSON and defaults to zero for older payloads.
  Existing constructors and deconstruction shapes are unchanged; new optional
  data uses init properties.

## 0.7.0 (2026-11-15)

- Add optional strong-authentication orchestration, native ASP.NET Core WebAuthn,
  TOTP, recovery codes, assurance and separate EF persistence configurations.
- Keep authority, policy, admission limits, key management and migrations explicit
  host responsibilities. No method is enabled by default.
- Add opaque interactive sessions for browser/PWA and Capacitor iOS/Android,
  atomic proof exchange and refresh, bounded retry recovery, current policy/epoch
  validation, per-device/global revocation and idempotent security-event invalidation.
- Add protected cookie/CSRF and native bearer/binding transports, explicit CORS
  and app-association metadata with approved Android signing-certificate origins.
- Verify real SQLite/PostgreSQL concurrency, audit rollback and populated-schema
  upgrades; add a PostgreSQL CI service job and SDK-only test orchestration.
- Clean unused imports and enforce IDE0005 in source and installed authoring
  consumer checks without requiring XML documentation on every public symbol.
- Add headless documentation contracts and a .NET export tool. Prepare foundation's
  own authored guides, compiled public API reference, navigation/search, source
  examples, JSON authoring schema and agent discovery index before any frontend.
- Use Cloudflare, Stripe and rfw as content/experience references; defer the visual
  renderer, app composition and OpenAPI imports to separate integrations.
- Extend verification with transactional authentication/replay tests, native
  software WebAuthn fixtures and independently installed documentation tooling.

## 0.6.0 (2026-11-15)

- Add optional cache, observability, HTTP/EF timing, OpenAPI, realtime, cron,
  SMTP, templating and validation adapters with provider-neutral application ports.
- Preserve the Infrastructure cache facade and move its implementation into an
  EF-free adapter. Keep existing Kernel/Application dependency boundaries.
- Add progressive typed MCP discovery/calling, mandatory host authority contracts
  and authenticated stateless HTTP. Package a separate readonly developer-docs MCP.
- Add a selected StyleCop authoring profile, formatter templates and a reusable
  Roslyn layout-check tool for first-party and third-party app developers.
- Centralize the target framework, enable transitive version pinning, lock restores
  and verify actual NuGet consumers/tools in the shared CI/release gate.
- Pin the SMTP dependency's PKCS transitive package to patched 10.0.14.


## 0.5.0 (2026-11-05)

- Add `FieldValidationError`, `RetryAfterError`, `LimitExceededError` and `ImpersonationRefusedError` as kernel
  error subtypes, declared on `Error` so they serialize without `ErrorPolymorphism.Register`.
  Their wire shape matches an existing host's (same members, codes and descriptions).
- Answer `RetryAfterError` with 429 and a `Retry-After` header from `ToApiResult`.
- Add `Slug` and `ItalianTaxIds` validators in `Fabricators.Kernel.Validation`: kebab-case slugs, codice fiscale
  shape and check character, partita IVA check digit. Length is checked before a non-backtracking generated regex.

## 0.4.0 (2026-11-05)

- Require .NET 10; update the SDK, Microsoft libraries, FusionCache and test tooling to stable releases.
- Add an enforcing antiforgery gate for JSON writes, anonymous endpoint opt-in and reviewed opt-out.
  Cover inline/fallback authorization policies and identity-bound token re-minting in integration tests.
- Add authenticated BFF visitor-IP resolution with configurable protocol headers, startup validation,
  proof-header removal and no implicit trust in Cloudflare or X-Forwarded-For headers.
- Make API-key rate limiting use the same resolved address and IPv6 /64 partitioning.
  The legacy boolean overload `ResolveClientKey(context, behindCloudflare)` remains source-compatible
  but ignores the flag and no longer trusts raw Cloudflare headers.
- Cap `Email` input at 320 characters and match it with a non-backtracking generated regex,
  so pathological input can no longer stall validation.
- Document consumer middleware order, BFF obligations and incremental adoption.

This is a breaking consumer upgrade from 0.3.x. Consumers must target .NET 10, recompile,
configure the BFF trust boundary and explicitly wire the new middleware. Package publication
and consumer deployment are separate steps.
