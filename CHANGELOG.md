# Changelog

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
  the strong authentication guide, "Upgrade from 0.21.x").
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
- Trace context: incoming `traceparent` is dropped by default
  (`IncomingTraceContext = None`). In the example product-style setup, where a BFF such as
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
- Guides: `docs/content/strong-authentication.md` ("Upgrade from 0.21.x"),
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
- Keep the consumer pagination parsing, normalization, defaults and HTTP mapping consumer-owned;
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
- Document existing confirmation wire contracts versus the consumer's product-owned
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
  renderer, example product app composition and OpenAPI imports to separate integrations.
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
  The legacy boolean overload remains source-compatible but no longer trusts raw Cloudflare headers.
- Cap `Email` input at 320 characters and match it with a non-backtracking generated regex,
  so pathological input can no longer stall validation.
- Document consumer middleware order, BFF obligations and incremental adoption.

This is a breaking consumer upgrade from 0.3.x. Consumers must target .NET 10, recompile,
configure the BFF trust boundary and explicitly wire the new middleware. Package publication
and consumer deployment are separate steps.
