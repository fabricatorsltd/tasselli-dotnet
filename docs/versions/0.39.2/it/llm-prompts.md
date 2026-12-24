# Provare Tasselli con un assistente di programmazione

Quattro prompt da incollare in un assistente di programmazione. Ognuno chiede
una piccola app che usa i pacchetti 0.39.2 pubblicati ed è autonomo, quindi
puoi partire da quello che preferisci. Le app successive coprono più parti di
Tasselli e richiedono più revisione da parte tua.

I prompt sono in inglese di proposito: così restano identici alla versione
inglese e usano gli stessi nomi delle guide e del codice.

## Prima di incollare

Ti servono un SDK .NET 10, un browser e una cartella vuota. Esegui una volta
`dotnet dev-certs https --trust`, perché le route di sessione richiedono HTTPS.
Lo strumento `dotnet ef` crea le migrazioni e l'assistente può installarlo.

L'assistente deve poter aprire pagine web ed eseguire comandi. I prompt puntano
al Markdown di ogni guida. L'[indice di tutte le guide](https://docs.fabricators.dev/tasselli/llms.txt)
è pensato per strumenti di questo tipo.

I risultati cambiano da un modello e da un'esecuzione all'altra. Leggi il
codice, esegui tu i controlli in fondo a ogni prompt e considera il risultato
una demo. Prima di usarlo sul serio, leggi
[Tasselli in produzione](/tasselli-dotnet/0.39.2/en/production).

## Il ricettario di famiglia: accesso con password

Ottieni una pagina di accesso, le sessioni, un limite alle password sbagliate e
un elenco di ricette. Ti serve solo quanto elencato sopra. Non ha secondo
fattore, reimpostazione della password, registrazione né schermata di audit.

```text
Build "The Family Recipe Vault", a small web app where a family keeps secret
recipes. A member signs in with a login name and a password, sees the list of
recipes, adds one and signs out. Seed two members and three silly recipes.
There is no second factor, no passkey, no password reset and no sign-up page.

Use the Tasselli .NET packages from nuget.org, all at version 0.39.2.

Stack:
- .NET 10 (target net10.0, even if a newer SDK is installed), ASP.NET Core
  minimal API, one project.
- EF Core 10 with SQLite: Microsoft.EntityFrameworkCore.Sqlite and
  Microsoft.EntityFrameworkCore.Design, both added with --version '10.0.*',
  because EF Core 11 does not support net10.0. Use dotnet-ef 10 too.
- A few plain HTML and JavaScript pages in wwwroot, served by the same app.
- The app runs at https://localhost:5201 with the .NET development certificate.
  Tasselli session routes need an HTTPS origin, so do not fall back to HTTP.

Packages:
- Tasselli.Authentication
- Tasselli.Authentication.AspNetCore
- Tasselli.Authentication.EntityFrameworkCore
- Tasselli.Infrastructure (the Argon2id password hasher)
- Tasselli.Kernel.AspNetCore

Read these pages before you write code:
- https://docs.fabricators.dev/tasselli/guides/identity-http.md (registration, a complete host, facts, login routes)
- https://docs.fabricators.dev/tasselli/guides/passwords.md (password services, tables, limits)
- https://docs.fabricators.dev/tasselli/guides/mobile-authentication.md (Required host composition, HTTP flow)
- https://docs.fabricators.dev/tasselli/guides/strong-authentication.md (Register and protect the lifecycle, and User ids)
- https://docs.fabricators.dev/tasselli/guides/authentication-paths.md
Every guide is listed in https://docs.fabricators.dev/tasselli/llms.txt
Some guides are long. Fetch them in full or section by section, and do not guess
what a truncated page says. The links show the latest release. If that is newer
than 0.39.2, use https://docs.fabricators.dev/tasselli/0.39.2/guides/ followed
by the same file name.

Facts to rely on, and to confirm in the guides:
- Tasselli has no sign-up and no user table. The app owns the users. Create the
  first ones at startup in Development with
  PasswordCredentialService.SetPasswordAsync, and read their passwords from
  .NET user secrets.
- The action limiter partition key is at least 32 random bytes, kept in user
  secrets. Persist the Data Protection keys to a folder that git ignores.
- Tasselli ships no migrations. Generate them with dotnet ef.
- SessionHttpOptions.BrowserOrigins is ["https://localhost:5201"].
- The browser calls GET /auth/session/browser/context first, and again after
  every page reload, signed in or not. Every write sends the X-Session-CSRF
  header. Each sign-in or refresh answer carries a new csrfToken.
- The access cookie lasts 5 minutes. On a 401, call the context route, then
  POST /auth/session/browser/refresh with its requestId, and repeat the request
  once. The CSRF token lasts 30 minutes: when refresh or sign-out answers 403,
  call the context route and repeat it once.
- Answers under /auth/identity are wrapped: the data is in value. Answers under
  /auth/session are not.
- StrongAuthenticationOptions.Methods is Primary only, LoginMethods is Password
  and StepUpMethods is Primary.

Steps:
1. Write a short plan: the services you register, the tables you map, the
   routes you call. Show it to me before you write code.
2. Create the project and add the packages.
3. Model the users and recipes, implement IAuthenticationFactsSource and
   IAuthenticationAccountResolver, register the services and map the tables.
4. Create and apply the EF migration.
5. Map the session, identity and login routes. Protect the recipe routes with
   the Tasselli session scheme.
6. Build the pages: sign in, recipe list, add a recipe, sign out.
7. Run the app and go through every check below yourself. Report what you
   could not check.

Do not:
- Invent types, methods, options or routes. If something you want is not in the
  guides or in the packages, stop, say what is missing and ask me.
- Write SQL by hand.
- Disable or weaken a security check, a certificate check, CSRF or a limit to
  make something work.
- Put passwords, keys or tokens in the source code or in files that git tracks.
- Write your own password hashing, session cookies or token format.

Done when I can see all of this:
- A wrong password and an unknown login name get the same refusal (400,
  Authentication.InvalidCredentials).
- A recipe request without a session answers 401.
- A correct password signs in, and the recipes appear.
- After sign-out the recipe request answers 401 again.
- The database holds no readable password.
- Last, because it locks that login for about 15 minutes: many wrong passwords
  in a row end in 429 with a Retry-After header.
```

## Il registro del faro: vedere cosa fa l'app

Ottieni lo stesso tipo di accesso con log JSON, metriche, tracce delle richieste
e health check. Ti serve anche un collector o una dashboard OTLP sulla tua
macchina, spesso avviato come container. Non copre gli avvisi, il campionamento
in produzione né una vista lato browser delle prestazioni delle pagine.

```text
Build "The Lighthouse Logbook", a small web app where keepers write down what
they see at night: the time, the weather, ships and odd lights. A keeper signs
in with a login name and a password, reads the log and adds entries. There is
no second factor. The point of the exercise is that I can see what the app is
doing: structured logs, metrics, request traces and health checks. Add one
button, "Foghorn", that makes a slow request with a named span of your own.

Use the Tasselli .NET packages from nuget.org, all at version 0.39.2.

Stack:
- .NET 10 (target net10.0, even if a newer SDK is installed), ASP.NET Core
  minimal API, one project.
- EF Core 10 with SQLite: Microsoft.EntityFrameworkCore.Sqlite and
  Microsoft.EntityFrameworkCore.Design, both added with --version '10.0.*',
  because EF Core 11 does not support net10.0. Use dotnet-ef 10 too.
- A few plain HTML and JavaScript pages in wwwroot, served by the same app.
- The app runs at https://localhost:5201 with the .NET development certificate.
  Tasselli session routes need an HTTPS origin, so do not fall back to HTTP.

Packages:
- Tasselli.Authentication
- Tasselli.Authentication.AspNetCore
- Tasselli.Authentication.EntityFrameworkCore
- Tasselli.Infrastructure
- Tasselli.Kernel.AspNetCore
- Tasselli.Observability
- Tasselli.Observability.AspNetCore
- Tasselli.Observability.EntityFrameworkCore
- Tasselli.Security.DataProtection (the key ring health check)
- Tasselli.Tenancy.EntityFrameworkCore (the database health check)

Read these pages before you write code:
- https://docs.fabricators.dev/tasselli/guides/identity-http.md (registration, a complete host, facts, login routes)
- https://docs.fabricators.dev/tasselli/guides/passwords.md (password services, tables, limits)
- https://docs.fabricators.dev/tasselli/guides/mobile-authentication.md (Required host composition, HTTP flow)
- https://docs.fabricators.dev/tasselli/guides/strong-authentication.md (Register and protect the lifecycle)
- https://docs.fabricators.dev/tasselli/guides/observability.md
- https://docs.fabricators.dev/tasselli/guides/production.md (Health checks)
Every guide is listed in https://docs.fabricators.dev/tasselli/llms.txt
Some guides are long. Fetch them in full or section by section, and do not guess
what a truncated page says. The links show the latest release. If that is newer
than 0.39.2, use https://docs.fabricators.dev/tasselli/0.39.2/guides/ followed
by the same file name.

Facts to rely on, and to confirm in the guides:
- Tasselli has no sign-up and no user table. The app owns the users. Create the
  first ones at startup in Development with
  PasswordCredentialService.SetPasswordAsync, and read their passwords from
  .NET user secrets.
- The action limiter partition key is at least 32 random bytes, kept in user
  secrets. Persist the Data Protection keys to a folder that git ignores.
- Tasselli ships no migrations. Generate them with dotnet ef.
- SessionHttpOptions.BrowserOrigins is ["https://localhost:5201"].
- The browser calls GET /auth/session/browser/context first, and again after
  every page reload, signed in or not. Every write sends the X-Session-CSRF
  header. Each sign-in or refresh answer carries a new csrfToken.
- The access cookie lasts 5 minutes. On a 401, call the context route, then
  POST /auth/session/browser/refresh with its requestId, and repeat the request
  once. The CSRF token lasts 30 minutes: when refresh or sign-out answers 403,
  call the context route and repeat it once.
- Answers under /auth/identity are wrapped: the data is in value. Answers under
  /auth/session are not.
- StrongAuthenticationOptions.Methods is Primary only, LoginMethods is Password
  and StepUpMethods is Primary.
- SQLite has no driver telemetry. Database spans come from the Tasselli EF Core
  interceptor, with IncludeDatabaseTraces on and
  AddTasselliDatabaseTracing for the app context.
- AddTasselliHttpDiagnostics adds the X-Tasselli-TraceId response header.
- Your own spans are exported only if you add their ActivitySource with
  AddOpenTelemetry().WithTracing(...) after AddTasselliObservability. Do not
  set up a second pipeline or exporter.
- The database check needs a tenant database router. For one database, that is
  AddTasselliSingleTenantDatabase.

Steps:
1. Write a short plan and ask me where telemetry should go: an OTLP collector
   or dashboard running on my machine. Give me the command to start one if I
   have none, and say what it downloads.
2. Build the sign-in and the logbook first. Create and apply the EF migration.
3. Add AddTasselliObservability with a service name and version, runtime
   metrics and database traces and metrics. Point it at the collector with the
   OTEL_EXPORTER_OTLP_ENDPOINT environment variable. The exporter speaks gRPC
   by default: use the gRPC port of the collector, usually 4317.
4. Add /health/live and /health/ready, with the database and key ring checks in
   the ready one only.
5. Show the trace id on the error page and next to each new entry.
6. Run the app and go through every check below yourself. Report what you
   could not check.

Do not:
- Invent types, methods, options or routes. If something you want is not in the
  guides or in the packages, stop, say what is missing and ask me.
- Write SQL by hand.
- Disable or weaken a security check, a certificate check, CSRF or a limit to
  make something work.
- Put passwords, keys or tokens in the source code or in files that git tracks.
- Write your own password hashing, session cookies or token format.
- Put passwords, entry text or login names in span names, span tags or log
  messages.

Done when I can see all of this:
- The console shows JSON logs with a trace id, and the collector shows the
  service name.
- I copy X-Tasselli-TraceId from a response, search for it in the collector and
  find that request, with at least one database span under it.
- The database span shows no SQL text and no parameter values.
- The Foghorn request shows your named span and takes visibly longer.
- /health/ready answers 200. Move the database file aside and put a folder in
  its place: it answers 503, while /health/live still answers 200.
- A wrong password is refused, and the password appears in no log or trace.
```

## Il grand hotel dei gatti: record che le persone modificano

Ottieni ruoli e permessi, un secondo fattore TOTP, scritture condizionali, una
conferma digitata e un audit trail che rivela le manomissioni. Ti servono anche
un'app di autenticazione e un visualizzatore SQLite. Non protegge l'audit trail
da chi controlla l'applicazione, perché SQLite non ha ruoli di database.

```text
Build "The Grand Cat Hotel", a small business app for the front desk. Staff sign
in and manage bookings: cat name, room, dates, dietary demands and price.
Two roles: "reception" can read and create bookings; "manager" can also change
prices and cancel bookings. A manager must use an authenticator app (TOTP) as a
second factor. Every change to a booking goes into a tamper-evident audit
trail with the person and a reason. Two people editing the same booking must
not overwrite each other. Cancelling a booking asks the manager to type the
cat's name and to confirm with a recent authenticator code.

Use the Tasselli .NET packages from nuget.org, all at version 0.39.2.

Stack:
- .NET 10 (target net10.0, even if a newer SDK is installed), ASP.NET Core
  minimal API, one project.
- EF Core 10 with SQLite: Microsoft.EntityFrameworkCore.Sqlite and
  Microsoft.EntityFrameworkCore.Design, both added with --version '10.0.*',
  because EF Core 11 does not support net10.0. Use dotnet-ef 10 too.
- A few plain HTML and JavaScript pages in wwwroot, served by the same app.
- The app runs at https://localhost:5201 with the .NET development certificate.
  Tasselli session routes need an HTTPS origin, so do not fall back to HTTP.

Packages:
- Tasselli.Authentication
- Tasselli.Authentication.AspNetCore
- Tasselli.Authentication.EntityFrameworkCore
- Tasselli.Infrastructure
- Tasselli.Kernel.AspNetCore
- Tasselli.Auditing
- Tasselli.Auditing.EntityFrameworkCore

Read these pages before you write code:
- https://docs.fabricators.dev/tasselli/guides/identity-http.md (registration, a complete host, MFA policy, routes)
- https://docs.fabricators.dev/tasselli/guides/passwords.md (password services, tables, limits)
- https://docs.fabricators.dev/tasselli/guides/mobile-authentication.md (Required host composition, HTTP flow)
- https://docs.fabricators.dev/tasselli/guides/strong-authentication.md (Register and protect the lifecycle, restricted sessions)
- https://docs.fabricators.dev/tasselli/guides/authorization.md (Product adapters, Combine permission and assurance)
- https://docs.fabricators.dev/tasselli/guides/conditional-writes.md
- https://docs.fabricators.dev/tasselli/guides/action-confirmation.md (Register it, Mark an endpoint, The challenge, Verify the challenge, The ticket)
- https://docs.fabricators.dev/tasselli/guides/audit-trail.md (Register, Mark the records, reasons, actor, sealing, verification, SQLite)
Every guide is listed in https://docs.fabricators.dev/tasselli/llms.txt
Some guides are long. Fetch them in full or section by section, and do not guess
what a truncated page says. The links show the latest release. If that is newer
than 0.39.2, use https://docs.fabricators.dev/tasselli/0.39.2/guides/ followed
by the same file name.

Facts to rely on, and to confirm in the guides:
- Tasselli has no sign-up and no user table. The app owns the users. Create the
  first ones at startup in Development with
  PasswordCredentialService.SetPasswordAsync, and read their passwords from
  .NET user secrets.
- The action limiter partition key is at least 32 random bytes, kept in user
  secrets. Persist the Data Protection keys to a folder that git ignores.
- Tasselli ships no migrations. Generate them with dotnet ef.
- SessionHttpOptions.BrowserOrigins is ["https://localhost:5201"].
- The browser calls GET /auth/session/browser/context first, and again after
  every page reload, signed in or not. Every write sends the X-Session-CSRF
  header. Each sign-in or refresh answer carries a new csrfToken.
- The access cookie lasts 5 minutes. On a 401, call the context route, then
  POST /auth/session/browser/refresh with its requestId, and repeat the request
  once. The CSRF token lasts 30 minutes: when refresh or sign-out answers 403,
  call the context route and repeat it once.
- Answers under /auth/identity are wrapped: the data is in value. Answers under
  /auth/session are not.
- StrongAuthenticationOptions.Methods is Primary and Totp. LoginMethods is
  Password. StepUpMethods is Primary and Totp. Mfa.RequiredRoles is
  ["manager"].
- A manager without a factor signs in to a restricted session: product routes
  answer 403 Authentication.SessionRestricted until TOTP is enrolled.
  Enrollment takes a fresh password proof in the X-Tasselli-Step-Up header,
  and the body of POST /auth/identity/factors/totp/enrollment needs a name.
- An audited entity needs the [AuditedRecord] attribute, IsAuditedRecord in the
  model and, for updates of detached entities, a concurrency token.
- IsAuditedRecord adds no table or column. Apply migrations with
  dotnet ef database update.
- The audit sealer signs checkpoints with an ES256 (P-256) PEM key. Generate
  one and keep it in user secrets. Set CheckpointEvery to 1 for this demo.
  Sealing runs in the background and can take about 5 seconds.
- AddTasselliAuditExport registers AuditChainVerifier.
- An audit entry names the actor by AuthenticationRules.SubjectKey(subject), a
  hash, not by the user id.
- The cancellation requires MultiFactor with a maximum age of one minute. The
  verification route also accepts the session's own authentication while it is
  that recent, so no new code is asked right after signing in with one.

Steps:
1. Write a short plan: roles, permissions, routes, which checks protect each
   route, and the tables. Show it to me before you write code.
2. Build sign-in and TOTP enrollment with a QR code or the setup key.
3. Add the permissions with AddTasselliAuthorization. Price changes need the
   permission and MultiFactor assurance.
4. Add the booking version, the ETag on reads and CheckIfMatch on writes. Make
   the update itself conditional on the version too.
5. Add the audit trail, a reason for every change and cancellation, the sealer
   and a "history" view of one booking.
6. Add the action confirmation for cancellation: challenge, typed name,
   step-up, ticket, and the consume in the same transaction as the change.
7. Add a manager-only "check the books" page that runs AuditChainVerifier over
   the records chain and lists the issues.
8. Run the app and go through every check below yourself. Report what you
   could not check.

Do not:
- Invent types, methods, options or routes. If something you want is not in the
  guides or in the packages, stop, say what is missing and ask me.
- Write SQL by hand.
- Disable or weaken a security check, a certificate check, CSRF or a limit to
  make something work.
- Put passwords, keys or tokens in the source code or in files that git tracks.
- Write your own password hashing, session cookies or token format.
- Update or delete audited rows with ExecuteUpdate or ExecuteDelete.

Done when I can see all of this:
- A wrong password is refused. A new manager cannot open a booking before
  enrolling TOTP.
- Reception gets 403 when it tries to change a price or cancel.
- Right after signing in with a code, a price change without If-Match gets 428.
  A second edit made from an old copy gets 412 and changes nothing.
- The history shows who changed what, when and why.
- Cancel with a wrong name is refused. More than a minute after my last code,
  cancel asks for a new one, and without it nothing is cancelled.
- About 10 seconds after the last change, "check the books" reports no issue.
  Then tell me how to edit one value in one stored audit entry with a SQLite
  viewer. After I do it, the check reports ContentAltered.
- Say in the README that on SQLite the app can write its own seals, so this is
  detection only.
```

## Il caveau delle uova di drago: step-up biometrico

Ottieni la registrazione di una passkey, l'accesso con passkey e un'azione
sensibile che solo una passkey conferma. Ti serve un dispositivo con Touch ID,
Windows Hello, un telefono o una chiave di sicurezza. Un autenticatore virtuale
negli strumenti per sviluppatori del browser esercita il flusso ma non dimostra
nulla sulla biometria. Le passkey su `localhost` non mostrano come si comporta
un dominio reale o un'app nativa. La parte nativa facoltativa richiede un
telefono fisico, gli account sviluppatore delle piattaforme e un indirizzo
HTTPS attendibile.

```text
Build "The Dragon Egg Vault", a web app for the keepers of a (fictional)
hatchery. Keepers sign in, see the eggs and add care notes. Releasing an egg
from the vault is the sensitive step: the keeper types the egg's name and then
confirms with a passkey, using the fingerprint, face or PIN of their device.
A password sign-in or an old session must never release an egg.

Use the Tasselli .NET packages from nuget.org, all at version 0.39.2.

Stack:
- .NET 10 (target net10.0, even if a newer SDK is installed), ASP.NET Core
  minimal API, one project.
- EF Core 10 with SQLite: Microsoft.EntityFrameworkCore.Sqlite and
  Microsoft.EntityFrameworkCore.Design, both added with --version '10.0.*',
  because EF Core 11 does not support net10.0. Use dotnet-ef 10 too.
- A few plain HTML and JavaScript pages in wwwroot, served by the same app.
- The app runs at https://localhost:5201 with the .NET development certificate.
  Tasselli session routes need an HTTPS origin, so do not fall back to HTTP.

Packages:
- Tasselli.Authentication
- Tasselli.Authentication.AspNetCore
- Tasselli.Authentication.EntityFrameworkCore
- Tasselli.Infrastructure
- Tasselli.Kernel.AspNetCore

Read these pages before you write code:
- https://docs.fabricators.dev/tasselli/guides/identity-http.md (registration, a complete host, routes, passkey login)
- https://docs.fabricators.dev/tasselli/guides/passwords.md (password services, tables, limits)
- https://docs.fabricators.dev/tasselli/guides/mobile-authentication.md (Required host composition, HTTP flow)
- https://docs.fabricators.dev/tasselli/guides/strong-authentication.md (Methods and assurance, Register and protect the lifecycle)
- https://docs.fabricators.dev/tasselli/guides/action-confirmation.md
- https://docs.fabricators.dev/tasselli/guides/native-app.md (Decide on passkeys, Step up and confirm an action)
Every guide is listed in https://docs.fabricators.dev/tasselli/llms.txt
Some guides are long. Fetch them in full or section by section, and do not guess
what a truncated page says. The links show the latest release. If that is newer
than 0.39.2, use https://docs.fabricators.dev/tasselli/0.39.2/guides/ followed
by the same file name.

Facts to rely on, and to confirm in the guides:
- Tasselli has no sign-up and no user table. The app owns the users. Create the
  first ones at startup in Development with
  PasswordCredentialService.SetPasswordAsync, and read their passwords from
  .NET user secrets.
- The action limiter partition key is at least 32 random bytes, kept in user
  secrets. Persist the Data Protection keys to a folder that git ignores.
- Tasselli ships no migrations. Generate them with dotnet ef.
- SessionHttpOptions.BrowserOrigins is ["https://localhost:5201"].
- The browser calls GET /auth/session/browser/context first, and again after
  every page reload, signed in or not. Every write sends the X-Session-CSRF
  header. Each sign-in or refresh answer carries a new csrfToken.
- The access cookie lasts 5 minutes. On a 401, call the context route, then
  POST /auth/session/browser/refresh with its requestId, and repeat the request
  once. The CSRF token lasts 30 minutes: when refresh or sign-out answers 403,
  call the context route and repeat it once.
- Answers under /auth/identity are wrapped: the data is in value. Answers under
  /auth/session are not.
- AddNativePasskeys serves browsers too. Here RelyingPartyId is "localhost" and
  Origins is ["https://localhost:5201"].
- StrongAuthenticationOptions.Methods is Primary and Passkey. LoginMethods is
  Password and Passkey. StepUpMethods is Primary and Passkey.
- Once a keeper has a passkey, a password sign-in answers secondFactorRequired
  with the method passkey. The sign-in page must complete that step.
- The release action requires AuthenticationAssurance.PhishingResistant with a
  maximum age of one minute. A passkey step-up without user verification only
  reaches Primary and must not release an egg.
- The verification route also accepts the session's own authentication while it
  meets the level and the age. Right after a passkey sign-in no second passkey
  prompt appears.
- The server never receives a fingerprint or a face. Do not send or trust any
  "biometric succeeded" flag from the page.

Steps:
1. Write a short plan: enrollment, sign-in, the confirmation exchange and the
   tables. Show it to me before you write code.
2. Build password sign-in, then passkey enrollment, then passkey sign-in, with
   the browser WebAuthn API.
3. Declare the release action with RequireTasselliActionConfirmation and the
   egg's name as the phrase. Consume the ticket in the transaction that
   releases the egg.
4. Handle the challenge in the page: show the phrase, run the passkey step-up,
   send the proof to the verification route, repeat the request with the
   ticket.
5. Run the app and go through every check you can without a real device. List
   the checks that only I can do.

Do not:
- Invent types, methods, options or routes. If something you want is not in the
  guides or in the packages, stop, say what is missing and ask me.
- Write SQL by hand.
- Disable or weaken a security check, a certificate check, CSRF or a limit to
  make something work.
- Put passwords, keys or tokens in the source code or in files that git tracks.
- Write your own password hashing, session cookies or token format.
- Offer the password or any weaker method as a way to release an egg.

Done when I can see all of this:
- A wrong password is refused.
- I enroll a passkey and then sign in with it.
- More than a minute after signing in, releasing an egg asks for the name and
  then for my fingerprint, face or PIN.
- A wrong name is refused and releases nothing.
- With the right name, cancelling the passkey prompt releases nothing.
- For a keeper with a passkey, a release request with no ticket gets a 403
  challenge, and a used ticket cannot release a second egg.
- A keeper with no passkey cannot release anything: the answer is 403
  Authentication.MfaSetupRequired.

Optional second part, only if I say I have a phone and the developer accounts:
a native app (SwiftUI or Kotlin) that signs in to the same server and confirms
a lesser action, moving an egg to another nest, with a device key. That action
requires MultiFactor. A device key is never PhishingResistant, so releasing an
egg stays passkey only: do not lower it. Register AddTasselliDeviceKeys. Read
https://docs.fabricators.dev/tasselli/guides/native-app.md first, mainly
"Register the native clients" and "Use a device key as a factor". Tell me before
you start what it needs: a physical phone with biometrics, an Apple team id or
an Android signing certificate fingerprint, and an HTTPS address with a trusted
certificate that the phone can reach. RelyingPartyId, Origins and BrowserOrigins
then change from localhost to that host. Passkeys made for localhost do not work
there, so each keeper enrolls a new one.
```

## Passi successivi

[Scegli un percorso di autenticazione](/tasselli-dotnet/0.39.2/en/authentication-paths), guarda
[cosa fa ogni pacchetto](/tasselli-dotnet/0.39.2/en/packages) oppure
[crea a mano la tua prima API](/tasselli-dotnet/0.39.2/en/first-api).
