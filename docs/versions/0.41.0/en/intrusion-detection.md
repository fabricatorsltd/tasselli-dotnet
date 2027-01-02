# Detect an intrusion with decoys and alerts

Use intrusion detection to learn quickly that someone is using data that only a
thief holds. Tasselli plants decoy accounts and decoy API credentials,
watches for requests to paths that no honest client visits, and delivers every
detection to a webhook or a mailbox, away from the machine an attacker may
control. A decoy has almost no false positives, because nothing legitimate ever
uses it.

Detection does not replace prevention. Attempt limits, session binding and
multi-factor policy still stop attacks; detection shortens the time between a
theft and your response. It also cannot see an attacker who holds the
application host and its keys (see [the threat model](/tasselli-dotnet/0.41.0/en/intrusion-detection#threat-model)).

Every part is opt-in. A host that registers nothing keeps its schema, wire
output and binaries. You can adopt it in stages:

1. Alerts with one sink. No product code, one database, three tables.
2. Honeypot routes. They need only the alerts.
3. Decoy accounts and decoy credentials. They need two product ports and the
   registry table.
4. A [drill](/tasselli-dotnet/0.41.0/en/security-drill) in your test environment that proves the alert
   path end to end.

## What you get

| Capability | Fires when | You register |
| --- | --- | --- |
| Decoy accounts | A login, email link, password reset, staff action, provider login or session start names a decoy | `AddTasselliDecoys` |
| Decoy API credentials | A planted token is presented at the bearer scheme or the client-credentials endpoint | `AddTasselliDecoys`, then `IssueCredentialAsync` |
| Honeypot routes | A request reaches a path such as `/.env` or `/wp-login.php` | `UseTasselliHoneypots` |
| Alerts | Any signal above | `AddTasselliSecurityAlerts` and one or more sinks |
| Drill | You run it, in a test environment only | `AddTasselliSecurityDrill`, `MapTasselliSecurityDrill` |

A **signal** is one detection, kept as evidence for its retention. An **alert**
is what a sink receives: signals collapsed by a deduplication key and a window,
with a count. A **placement** is where a decoy lives, usually a tenant: a key
of 1 to 128 characters from `[a-z0-9._-]`, such as `tenant.4f1c` or
`export.2026-11`. A **sink** is a named destination for alerts.

## Choose your packages

| Package | Contents |
| --- | --- |
| `Tasselli.Detection` | Registry and catalog, provisioner, signal writer, sealing, default router, mail sink |
| `Tasselli.Detection.EntityFrameworkCore` | Table mappings, registry and signal stores, the alert outbox and dispatcher, the decoy sweep, `AddTasselliSecurityAlerts`, `AddTasselliDecoys` |
| `Tasselli.Detection.AspNetCore` | `UseTasselliHoneypots`, the webhook sink, the drill route |
| `tasselli-drill` (tool) | A command line for the drill route, see [the drill](/tasselli-dotnet/0.41.0/en/security-drill) |

The contracts live in `Tasselli.Application` under
`Tasselli.Application.Security.Detection`, and the attempt seam under
`Tasselli.Application.Security.StrongAuthentication`. Install the three
packages at the same version.

## Create the keys

Detection uses two keys. Each is at least 32 random bytes. They are separate so
that you can run alerts without decoys.

| Key | Option | Protects |
| --- | --- | --- |
| Detection key | `DetectionOptions.Key` | Seals signals and deliveries and keys every tag and deduplication value |
| Decoy key | `DecoyOptions.Key` | Encrypts the decoy registry and derives decoy values |

Keep both in your secret store. Never put them in the database they protect, and
never derive them from the Data Protection key ring: a key stored next to the
data it seals protects nothing against a database dump. A missing or short key
fails registration or start with `Detection.KeyMissing`.

```bash
# One key: 32 random bytes, base64 encoded
openssl rand -base64 32
```

The registry export is encrypted to **escrow recipients**, so it stays readable
when the decoy key is lost. Create a P-256 key pair, keep the private key
offline, and give Tasselli only the public key:

```bash
openssl ecparam -name prime256v1 -genkey -noout -out escrow-private.pem
openssl ec -in escrow-private.pem -pubout -out escrow-public.pem
```

## Map the detection tables

Detection stores its rows through EF Core. Tasselli ships the mappings and no
migration: you generate it with your own tooling. A separate database with its
own credentials is recommended (see
[what a database dump shows](/tasselli-dotnet/0.41.0/en/intrusion-detection#what-a-database-dump-shows)); a separate context
type is the simplest way to get one.

```csharp
public sealed class DetectionDbContext(DbContextOptions<DetectionDbContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.AddTasselliSecurityAlertTables("detection");
        modelBuilder.AddTasselliDecoyRegistryTable("detection");
    }
}
```

- `AddTasselliSecurityAlertTables` maps `security_signals`,
  `security_alert_markers` and `security_alert_deliveries`.
- `AddTasselliDecoyRegistryTable` maps `security_decoy_registry`. You need it
  only for decoys.
- The detection entities are `internal`. They do not appear in your own model
  tests, you cannot query them through your own `DbSet`, and a context that maps
  them cannot use a compiled model (`dotnet ef dbcontext optimize`), because the
  generated model cannot name an internal type of another assembly. Keep the
  detection context out of your compiled models. Tables, columns and
  indexes follow the conventions of the other Tasselli stores: snake_case
  names, an optional schema, instants as UTC ticks, no foreign key to your
  tables.
- The context needs an `IDbContextFactory<TContext>`. Register it with
  `AddDbContextFactory`.
- The tables work on SQLite, PostgreSQL and SQL Server. Tasselli's tests run on
  all three, with SQL Server 2022.

## Register alerts and sinks

`AddTasselliSecurityAlerts` registers the signal writer, the alert outbox and
dispatcher, the default router and the retention job. Add one or more sinks in
the same call:

```csharp
builder.Services.AddDbContextFactory<DetectionDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("Detection")));

builder.Services.AddTasselliSecurityAlerts<DetectionDbContext>(
    options =>
    {
        options.Key = [.. Convert.FromBase64String(builder.Configuration["Detection:Key"]!)];
    },
    sinks => sinks
        .AddWebhookSink("soc", webhook =>
        {
            webhook.Endpoint = new Uri("https://alerts.example.com/hooks/tasselli");
            webhook.Secrets = [builder.Configuration["Detection:WebhookSecret"]!];
        })
        .AddMailSink("oncall", mail =>
        {
            mail.Recipients = ["security@example.com"];
            mail.Sender = "alerts@example.com";
        })
);
```

`AddWebhookSink` lives in `Tasselli.Detection.AspNetCore` and `AddMailSink`
in `Tasselli.Detection`. A sink name is 1 to 64 characters from
`[a-z0-9._-]` and unique per host; a bad or duplicate name throws at
registration.

| Option | Default | Meaning |
| --- | --- | --- |
| `Key` | none | The detection key, at least 32 bytes |
| `BucketSize` | 1 hour | The time bucket of tags and clear columns: a whole number of minutes that divides an hour, 5 minutes to 1 hour |
| `QueueCapacity` | 10,000 | In-memory queue per severity, 1 to 100,000 |
| `FlushInterval` | 1 second | How often queued signals are written, 50 milliseconds to 30 seconds |
| `MaxAlertsPerSourcePerHour` | 20 | Alerts per source and hour before suppression |
| `MaxAlertsPerPlacementPerHour` | 50 | Alerts per placement and hour before suppression |
| `MaxSourcesPerDecoyPerHour` | 10 | Distinct sources per decoy and hour, then one summary |
| `MaxDrillAlertsPerRun` | 50 | Alerts per drill run |
| `SignalRetention` | 180 days | How long signals are kept, 7 days to 2 years |
| `SourcePrecision` | `Full` | `Full` or `Truncated` (IPv4 cut to `/24` before sealing) |
| `MaxDeliveryAge` | 24 hours | A delivery older than this is marked failed; at least `BucketSize` |

### How an alert travels

`ISecuritySignalWriter.TryWrite` appends to an in-memory queue and returns. It
never blocks and never touches the database, so a login path can call it. A
background job writes the queued signals in one transaction each
`FlushInterval`, deduplicates them, applies the caps and creates one delivery
row for each destination sink. A dispatcher, which you do not register
separately, delivers the rows with at-least-once semantics: it retries with a
backoff that starts at 1 second and doubles up to 15 minutes, and marks a delivery failed after
`MaxDeliveryAge`. Each sink has a loop of its own, so a destination that does not
answer delays its own alerts only. For each batch of 20 the dispatcher reads the 60
alerts due for the longest time and the 60 due most recently, and takes the most severe
of them first. A few places of the batch go to the oldest, so that every alert leaves.

Signals that are queued and not yet written are lost when the process crashes.
Normally that is less than one second of signals. For the password path the
decoy sweep recovers them (see [the decoy sweep](/tasselli-dotnet/0.41.0/en/intrusion-detection#the-decoy-sweep)).

A signal field has a byte limit: `Detail` 400 bytes, the rule 64, the placement
128, the source 64 and the subject and actor keys 128. `TryWrite` cuts
attacker-influenced text at a UTF-8 boundary and never drops the signal for it.

### Set the host shutdown timeout

The dispatcher gives a sink call up to 60 seconds and the final delivery-state
updates in the database up to 30 more. Set the host shutdown timeout to **at least 90 seconds**, or a
delivery that is in flight when the host stops can be cut off and sent again:

```csharp
builder.Services.Configure<HostOptions>(options =>
    options.ShutdownTimeout = TimeSpan.FromSeconds(90));
```

### Webhook sink

The webhook sink posts one JSON message per alert and signs it in the Standard
Webhooks layout.

| Option | Default | Meaning |
| --- | --- | --- |
| `Endpoint` | none | An absolute `https` URL without credentials or fragment |
| `Secrets` | none | 1 to 3 secrets, each `whsec_` and the base64 of at least 32 bytes |
| `Timeout` | 10 seconds | Above zero and at most **50 seconds** |
| `IncludeSourceAddress` | `true` | Puts the client address in the payload |

- The sink owns its `HttpClient`. It is not built from `IHttpClientFactory`, so
  handlers you add to every factory client (retry or resilience policies,
  service discovery, URL logging) are not in its path, and a POST is never
  retried behind the dispatcher's back. It never follows redirects: a redirect
  is a permanent failure.
- The timeout is at most 50 seconds because the dispatcher cancels a sink call
  after 60. A larger value fails registration.
- A `2xx` answer is delivered. `408`, `429`, `5xx`, a timeout and a connection
  failure are retried, and `Retry-After` is honoured (at most one hour). Any
  other status is permanent.

The payload:

```json
{
  "id": "msg_3f1c...",
  "alertId": "0b5c...",
  "update": false,
  "type": "tasselli.security.alert",
  "rule": "decoy.login.attempt",
  "severity": "High",
  "firstSeenAt": "2026-11-24T10:15:03Z",
  "lastSeenAt": "2026-11-24T10:15:03Z",
  "count": 1,
  "placement": "tenant.4f1c",
  "source": "ip:203.0.113.9",
  "drill": false,
  "tasselliVersion": "0.29.0"
}
```

`source` appears only with `IncludeSourceAddress`; `detail` and `drillRunId`
appear when they have a value. An update alert has its own `id` and the same
`alertId` as the alert it updates. Headers carry `webhook-id`, `webhook-timestamp`
and `webhook-signature`: a space-separated list of `v1,` and the base64
HMAC-SHA256 of `id.timestamp.body` under each active secret. Verify as the
[Standard Webhooks](https://www.standardwebhooks.com) specification describes:
reject a timestamp more than 5 minutes away, and remember ids for 10 minutes. A
.NET receiver can call `StandardWebhookSigner.Verify` from `Tasselli.Kernel`
([Sign and verify Standard Webhooks](/tasselli-dotnet/0.41.0/en/webhook-signing)), which is the code
the sink signs with. A retry of the same message reuses the id with a new
timestamp and signature.

Rotate a secret by adding the new one (up to three are active and all of them
sign), updating the receiver, then removing the old one.

### Mail sink

The mail sink sends through the system `IMailTransport`, so it works with every
transport Tasselli ships. It never writes to your `mail_outbox` tables: alert
mail would otherwise sit next to the data a thief can dump.

| Option | Default | Meaning |
| --- | --- | --- |
| `Recipients` | none | At least one bare mailbox |
| `Sender` | none | A bare mailbox; its domain is at most 180 characters |
| `MaxMailsPerHour` | 10 | Mails per hour **and node**, then one digest per hour; Critical alerts have a count of their own with the same limit |
| `IncludeSourceAddress` | `false` | Puts the client address in the mail |
| `Culture` | `en` | The packaged template, `en` or `it` |

Lower alerts never spend the count of the Critical ones: a Critical alert is
mailed at once even when the others have used up the hour. Past
`MaxMailsPerHour` Critical alerts in one hour, the next ones wait for the digest,
which lists them first. One planted secret used from many networks raises up to
`MaxSourcesPerDecoyPerHour` of them, 10 by default like `MaxMailsPerHour`: set the
mail limit higher, so that the alert of another decoy is still mailed at once.

The hourly counts live in memory on each node, so a node sends up to twice
`MaxMailsPerHour` before the digest and a fleet of N nodes N times as many. Drill
alerts carry a `[DRILL]` subject prefix and are not counted.

A mail whose outcome is unknown, for example because the server took it and
answered too late, is sent again: an alert arrives at least once, and here several
times. The wait before the next copy doubles up to one hour, from one minute for a
single alert and from 5 minutes for a digest. Each node counts on its own, and from
the beginning after a restart. A single alert is given up when its next copy would come
after `MaxDeliveryAge`, so up to one hour before it. A digest is sent again until a send
succeeds or the node restarts, and the alerts held meanwhile wait for its next copy. With
a slow SMTP server, raise `SmtpOptions.TimeoutMilliseconds`, 10 seconds by default; the
dispatcher stops a sink after 60 seconds.

### Routing

The default router sends every alert to every sink. To route by rule or
severity, register your own `ISecurityAlertRouter`:

```csharp
public sealed class SeverityRouter : ISecurityAlertRouter
{
    private static readonly ImmutableArray<string> ForCritical = ["soc", "oncall"];
    private static readonly ImmutableArray<string> ForOthers = ["soc"];

    public ValueTask<ImmutableArray<string>> RouteAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(alert.Severity == SecuritySeverity.Critical ? ForCritical : ForOthers);
}

builder.Services.AddSingleton<ISecurityAlertRouter, SeverityRouter>();
```

The router runs inside the flush transaction. It **must do no I/O and must not
block**: no database call, no HTTP call, no lock that another thread can hold. It
only chooses names from the sinks you registered.

Send deception alerts to operator sinks only. A router that sends a `decoy.*`
alert to a sink a tenant owns tells that tenant's administrators which accounts
are decoys. Detection has no tenant-scoped rules, so route to no tenant sink
at all.

Routing by severity has a cost: the `Sink` column of `security_alert_deliveries`
is stored in clear, so a reader of the table learns the severity class of a
delivery from the sink it went to. Route by severity only when you accept that.

## Register decoys

A decoy account is a real account row that no person owns. A decoy API credential
is a plausible token that you plant where only a thief looks. Both need the
registry, two ports of your product, and escrow recipients.

```csharp
builder.Services.AddScoped<IDecoyAccountWriter, AppDecoyAccountWriter>();
builder.Services.AddScoped<IDecoyPersonaSource, AppDecoyPersonaSource>();

builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("App")));

builder.Services.AddTasselliDecoys<AppDbContext>(options =>
{
    options.Key = [.. Convert.FromBase64String(builder.Configuration["Decoys:Key"]!)];
    options.EscrowRecipients = [File.ReadAllText("escrow-public.pem")];
    options.ProvisioningActorKey = "system.provisioning";
});
```

Keep `HostOptions.ServicesStartConcurrently` at `false` (the default): decoy
registration relies on hosted services starting one after another, so the gates
and the first registry load finish before the provisioning job starts.

`TIdentityContext` is the context that maps `authentication_audit`. The decoy
sweep reads it through an `IDbContextFactory<TIdentityContext>` that you register
(as above). Call `AddTasselliSecurityAlerts` first: the registry lives in the
detection context and is read through its factory.

| Option | Default | Meaning |
| --- | --- | --- |
| `Key` | none | The decoy key, at least 32 bytes |
| `RetiredKeys` | none | Earlier decoy keys, tried by key id until a rekey |
| `EscrowRecipients` | none | At least one PEM P-256 public key |
| `DomainMode` | `OperatorDomains` | `OperatorDomains` or `TenantDomain` |
| `ProvisioningActorKey` | none | Your existing system actor key, see below |
| `Crackable` | `false` | Gives decoys crackable passwords; needs `AllNodesConfirmed` |
| `AllNodesConfirmed` | `false` | You assert that every node has decoys registered |
| `CreateCredentialRow` | `true` | Also creates a product row for each planted credential |
| `MaxPerPlacement` | 16 | Decoys per placement, 1 to 64 |
| `MaxGlobalExclusion` | 1,000 | The largest global exclusion list, 1 to 1,500 |
| `RefreshInterval` | 60 seconds | How often each node reloads changed registry shards, 1 second to 1 hour |
| `ProvisionSpread` | 14 days | The period over which decoys are created at random times |
| `ValidateCrackableAtStartup` | `true` | Draws 100 candidates and refuses to start when fewer than 10 pass |
| `EnrollSecondFactor` | `false` | Reserved. A value of `true` is refused |

`ProvisioningActorKey` must be the key your product already writes for real
system-created accounts, for example its provisioning service principal. A
dedicated "decoy" key would mark every decoy, and a real person's key would
fabricate that person's action in a validated trail. A product with no
system-created accounts has no plausible key, and decoy accounts there carry a
residual tell (see [residual tells](/tasselli-dotnet/0.41.0/en/intrusion-detection#residual-tells)).

`DecoyEntry.Environment`, `DecoyEntry.EnvironmentRetired`, `DecoyEnvironmentUse`
and `IDecoyPersonaSource.EnvironmentFor` are reserved so that the contract does
not change when a later release adds decoy environments. They are inert:
leave `EnvironmentFor` at its default.

### Start gates

Registration checks the options. Start checks everything that needs your other
registrations, before the registry loads, so a host that cannot serve decoys
never reaches its first login:

| Error | Cause |
| --- | --- |
| `Detection.KeyMissing` | The decoy key, or a retired key, is missing or shorter than 32 bytes |
| `Detection.NodesNotConfirmed` | `Crackable` or `TenantDomain` without `AllNodesConfirmed` |
| `Detection.PaddingRequired` | Email-link login or password reset runs with a zero minimum duration |
| `Detection.CrackableUnavailable` | Fewer than 10 of 100 crackable candidates pass your password policy |

Other failures name what is missing: the account writer, the persona source,
`AddTasselliSecurityAlerts`, `AddTasselliPasswords`, the registry mapping, a
`StrongAuthenticationOptions.Authority`, escrow recipients that parse as P-256
public keys, an actor key of 1 to 128 ASCII letters, digits and `.`, `_`, `:`,
`-`. Set a non-zero `EmailLink.MinimumDuration` and `ResetMinimumDuration`: the
padding hides that a decoy skips the intent and the mail.

Tasselli logs one warning at start when the detection and identity contexts
use the same database.

With `Crackable`, `ValidateCrackableAtStartup` draws 100 candidates and calls
every registered `IPasswordCandidateCheck` for each. When that check queries an
external breach service, this means up to 100 outbound requests at start. Set the
option to `false` to validate when a decoy is provisioned instead.

### Mixed fleets

A node that does not know decoys would, during a rolling deploy,
send a real reset or login mail to a decoy address, and it would grant a session
for a decoy whose password was cracked. A random decoy password cannot verify,
so the default (`Crackable = false`, `OperatorDomains`) is safe in a mixed
fleet. `Crackable` and `TenantDomain` both refuse to start until you set
`AllNodesConfirmed`, which is your statement that every node has
decoys registered. Setting it wrongly re-opens that gap.

### Implement the account writer

`IDecoyAccountWriter` creates and deletes the product rows of a decoy. The
provisioner takes the user id of a planned decoy from the `IUserIdGenerator` you
register for your own users (see [User ids](/tasselli-dotnet/0.41.0/en/strong-authentication#user-ids)),
passing the planned creation time, so the id has the same version and form as any
other id your product creates. A time-ordered generator puts the planned time in
the id, and the provisioner calls `CreateAsync` at that time. It stores the id, so
the generator runs once per decoy.

```csharp
public sealed class AppDecoyAccountWriter(AppDbContext db) : IDecoyAccountWriter
{
    public async Task CreateAsync(DecoyAccountSpec spec, CancellationToken cancellationToken)
    {
        db.Users.Add(new AppUser
        {
            Id = spec.Subject.UserId,
            TenantId = TenantOf(spec.PlacementKey),
            Email = spec.Login,
            DisplayName = spec.DisplayName,
        });
        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task DeleteAsync(DecoyAccountSpec spec, CancellationToken cancellationToken)
    {
        Guid id = spec.Subject.UserId;
        await db.Users.Where(user => user.Id == id).ExecuteDeleteAsync(cancellationToken);
    }
}
```

Your obligations, which Tasselli cannot check:

- Insert the row through the same storage path as a real system-created account:
  tenant membership, no role, no grant.
- Send no invitation, welcome message or any other mail.
- Keep directory sync, domain claims and similar features away from the row: they
  must not own, deprovision or reassign it. Either exclude decoys from those
  features, or do not place decoys in tenants that use them.
- If you audit your user entity (`IsAuditedRecord`), create and delete the row
  under the same `IAuditScope.RunAs` actor and reason you use for real
  system-created accounts. Detection's own tables are never audited.
- `DeleteAsync` can run again for a row that is already gone, when a retirement
  overlaps a creation. Treat a missing row as deleted.
- Make your `ISessionPrincipalSource` return a decoy as an ordinary user with an
  **empty, not default**, `Roles` array. A null answer, a default array or a mismatched
  subject makes the session service throw before the store transaction, so
  `/login` would answer a decoy id measurably differently from a real user id.
- Optionally, `CreateCredentialAsync` and `DeleteCredentialAsync` store the
  product row of a planted credential. Set `Audience` and `Scopes` to values you
  issue and `OwnerVersion` to the owner's current version.

### Implement the persona source

`IDecoyPersonaSource` supplies a plausible person and the login domain. Generate
names; never use the name of a real person. `Create` must return the same person
for the same seed: the provisioner calls it again when it retires the decoy, and
derives the display name that `DeleteAsync` receives from it.

```csharp
public sealed class AppDecoyPersonaSource(TenantDirectory tenants) : IDecoyPersonaSource
{
    public DecoyPersona Create(ReadOnlySpan<byte> seed, string placementKey) =>
        Personas.FromSeed(seed);

    public string Domain(ReadOnlySpan<byte> seed, string placementKey, DecoyDomainMode mode) =>
        mode == DecoyDomainMode.TenantDomain
            ? tenants.VerifiedDomain(placementKey)
            : "mail.example.com";

    public DecoyDomainMode? ModeFor(string placementKey) =>
        tenants.AllowsDeceptionData(placementKey) ? DecoyDomainMode.TenantDomain : null;
}
```

`DecoyPersona` carries a given name, a family name and a login local part. End
the local part with a 2 to 4 digit suffix: a guessed login then almost never hits
a decoy by accident, and a real person whose address collides with one is very
unlikely.

### Choose a domain mode

| Mode | Login domain | Mail that leaks lands with |
| --- | --- | --- |
| `OperatorDomains` (default) | A domain you own | You |
| `TenantDomain` | A domain the tenant verified with your product | The tenant: its catch-all or IT team |

With `TenantDomain` the decoy looks like a colleague, which suits a business
tenant. It also places a fake identity inside data the customer controls, so you
need the customer's agreement first, in the contract or the data processing
agreement. Tasselli does not decide whether that clause exists. Build the
check into `ModeFor`, as above.

- `Domain` must return only a domain the tenant verified. The provisioner also
  refuses a packaged list of public mail providers and any domain your
  `IsPublicMailDomain` hook flags, with `Detection.DomainRefused`.
- `DomainMode` sets the host default; `ModeFor(placementKey)` overrides it per
  placement. The `AllNodesConfirmed` gate applies to every placement that
  resolves to `TenantDomain`.
- A change of mode affects only decoys created afterwards.
- Your product must never reject a whole domain as a decoy domain: anyone could
  then mark every user of that domain.
- A decoy on an unrelated domain inside a business tenant is a residual tell, so
  prefer `TenantDomain` for those tenants, with the agreement.

## Provision decoys and plant credentials

Provision from your own flows, for example when you create a tenant:

```csharp
ImmutableArray<DecoyEntry> planned = await provisioner.EnsureAccountsAsync(
    "tenant.4f1c",
    count: 3,
    cancellationToken
);
```

`EnsureAccountsAsync` is idempotent: it makes the placement hold `count`
decoys, up to `MaxPerPlacement` (`Detection.PlacementFull` above it), for a
placement key of the allowed charset (`Detection.InvalidPlacement` otherwise).

- Each missing decoy is **planned** at a random time within `ProvisionSpread`
  and no earlier than one `RefreshInterval` from now, so the decoys of a tenant
  do not appear as a burst of rows with adjacent times. A background job creates
  the product rows and sets the password at the planned time. Nothing is
  backdated: the product row, the Tasselli rows and the audit rows carry the
  real creation time.
- The registry entry is written first, and the product rows follow one
  `RefreshInterval` later, so every node knows a decoy before its rows exist.
- The registry entry records its state in `DecoyEntry.Generation`: `0` planned
  (no product rows, `CreatedAt` is the planned time), `1` created, `2` retiring
  (rows are being deleted) and `3` a planted credential without a product row.
  Product counts see state `1` only.
- The password is a random string of at least 24 characters (longer when your
  password policy requires it), or with `Crackable = true` a rule-mangled dictionary word that your password policy and any
  `IPasswordCandidateCheck` accept. A crackable decoy proves a dump plus
  offline cracking, but only against a dictionary-plus-rules attacker (see
  [the threat model](/tasselli-dotnet/0.41.0/en/intrusion-detection#threat-model)). The estimate, **not
  verified**: one GPU rig, a word list of 10^6 words and a rule set of 10^3 rules,
  which is 10^9 guesses per account, against Argon2id at your configured
  parameters at 10^3 to 10^4 guesses per second. That is 1 to 12 days per decoy.
  Argon2id throughput depends on the memory cost, and a rig ten times larger
  divides the time by ten.

Plant a credential where only a thief looks:

```csharp
PlantedCredential planted = await provisioner.IssueCredentialAsync(
    "tenant.4f1c",
    CredentialKind.PersonalAccessToken,
    label: "deploy .env in the infrastructure repository",
    cancellationToken
);
// planted.Secret is the value to place in the file. Store nothing else.
```

The selector and the secret have the formats of real credentials. The secret is
returned by this call and by `RedisplayCredentialAsync`, and is otherwise kept
only inside the encrypted registry. The label (200 characters at most) records
where you planted it.

- Plant in places a thief reads: `.env` and `appsettings.*.json` files in private
  repositories and deployment artifacts, CI variables, password-manager entries
  named like service accounts, backup archives, internal wiki pages and
  object-storage buckets. Plant where nothing legitimate reads. A decoy inside
  the product database is worthless, because a dump already shows it.
- With `CreateCredentialRow` the job also creates a product row, so a thief who
  holds both the file and the dump sees a consistent row. Its stored hash is that
  of a different random secret, so a catalog miss can never authenticate the
  planted value.
- The name in that row comes from a list of ten in Tasselli, and the owner of a personal token is a decoy account of the same
  placement when there is one. Your `CreateCredentialAsync` may store both as
  your product would: set `Name` and `Owner` with the `Audience` and `Scopes`.
  Detection reads neither.
- A credential is never reissued. Its row expires like a real one, and detection
  keys on the selector before any validity check, so an expired decoy still
  fires when presented. To refresh the lure, issue a new decoy and plant it.

## Make your product skip decoys

A decoy is a real row. Anything your product does with users must treat it as
absent:

| Where | What to do |
| --- | --- |
| Lists, search, directories and exports | Exclude decoys with `IDecoyCatalog.GetExclusions` |
| Counts, statistics, billing seats and licences | Count in SQL, then subtract `IDecoyCatalog.Count(kind, placementFilter)` |
| Mail campaigns, notifications, inactive-account cleanup | Skip decoys |
| Analytics and processor exports | Exclude decoys |
| User creation that collides with an existing address | Answer as usual and raise `decoy.collision` |
| Observers of `ISecurityEventObserver` | Skip decoys; see below |
| Observers of `IAccessContextObserver` | Skip decoys by account key |
| The audit export and the chain verification of the [audit trail](/tasselli-dotnet/0.41.0/en/audit-trail) | Do not filter: the chain must stay verifiable, and an exporter is an auditor under a permission |
| `IAccessHistory` | No change: it returns a decoy's history only to a caller who names the decoy subject |
| Data-subject export and erasure | Skip decoys: a decoy is not a data subject |

Tasselli's own flows already skip decoys: no mail goes to a decoy, staff reset
and impersonation are refused or silent, and no session ever starts. Tasselli
exposes no user listing.

Exclude from a list:

```csharp
DecoyExclusions decoys = catalog.GetExclusions(tenantPlacement);
List<Guid> hidden = [.. decoys.UserIdsAs(id => Guid.Parse(id))];

List<AppUser> users = await db.Users
    .Where(user => user.TenantId == tenantId && !hidden.Contains(user.Id))
    .ToListAsync(cancellationToken);
```

`UserIdsAs<TKey>` parses once per registry version and caches the result, for
products whose keys are `Guid` or `long` instead of strings. `GetExclusions`
returns at most `MaxPerPlacement` values per kind, so a per-tenant query stays
small. `GetAllExclusions` returns every decoy and throws
`Detection.ExclusionTooLarge` above `MaxGlobalExclusion`; use it for no more than
a platform-wide statement, and count platform-wide figures with `Count`. A list
that one statement filters, `UserIds` and `Logins` together for example, counts
as one budget, because SQL Server accepts at most 2,100 parameters per
statement.

On EF Core 10.0.16, SQLite and SQL Server send one scalar parameter per element,
padded the way Tasselli counts it: exact up to 5 elements, then multiples of 10
up to 200, of 50 up to 1,000 and of 100 above. PostgreSQL sends one array
parameter per list. The largest statement the budget allows is 1,500 parameters.

Count with a subtraction:

```csharp
int real = await db.Users.CountAsync(user => user.TenantId == tenantId, cancellationToken);
int shown = real - catalog.Count(DecoyKind.Account, placement => placement == tenantPlacement);
```

Collisions turn an oracle into a detector. When creating a user hits an existing
address, ask the catalog before you answer:

```csharp
if (catalog.IsDecoyLogin(address))
{
    signals.TryWrite(new SecuritySignal(
        Guid.NewGuid(),
        SecurityRules.DecoyCollision,
        SecuritySeverity.High,
        clock.GetUtcNow()
    ) { PlacementKey = tenantPlacement });
}
return Conflict(); // the ordinary answer
```

A tenant administrator who probes addresses then triggers an alert and learns
nothing. If a real person's address collides with a decoy, retire that decoy.

### Observers that mail or notify

`ISecurityEventObserver` sees events for decoys: the provisioning `PasswordSet`
event, and `PasswordResetIssued` when staff issue a reset for a decoy (the
service runs the full path and skips only the token and the mail). An observer
that mails, notifies or opens a ticket must skip decoys:

```csharp
public sealed class ResetNotice(IDecoyCatalog catalog, ResetMailer mailer) : ISecurityEventObserver
{
    public async Task OnEventAsync(SecurityEvent securityEvent, CancellationToken cancellationToken)
    {
        if (securityEvent.Kind == SecurityEventKind.PasswordResetIssued
            && !catalog.IsDecoySubject(securityEvent.Subject))
        {
            await mailer.NotifyAsync(securityEvent.Subject, cancellationToken);
        }
    }
}
```

`IAccessContextObserver` receives the decoy's `PasswordRejected` rows, keyed by
`AccountKey` only. Use `catalog.IsDecoyAccountKey(accessEvent.AccountKey)`.

## What fires

Each login path asks the in-memory catalog after the same reads and checks it
does for any account, and on a match hands one attempt to the signal writer. The
answer the client sees is the answer for an ordinary failure, with the same
status, body and limits.

| Path | The client gets | Rule | Severity |
| --- | --- | --- | --- |
| Password, wrong password | The ordinary failure | `decoy.login.attempt` | High |
| Password, correct decoy password | The same failure: no session, no rehash | `decoy.login.verified` | Critical |
| Second factor | The invalid-code answer | `decoy.second-factor.attempt` | Critical |
| Email link request | `202`, padded, no intent, no mail | `decoy.email-link.request` | High |
| Email link redeemed | A refusal | `decoy.email-link.redeemed` | Critical |
| Password reset request | `202`, padded, no token, no mail | `decoy.reset.request` | High |
| Password reset redeemed | The answer for an unresolvable principal | `decoy.reset.redeemed` | Critical |
| Staff reset | Returns as for any subject, no mail | `decoy.staff.reset` | High |
| Staff impersonation | The denial of a refused target | `decoy.staff.impersonation` | High |
| Provider login, decoy subject resolved | `Authentication.ExternalRejected` | `decoy.oidc.resolved` | High |
| Provider login, email claim equals a decoy login | Unchanged: the registration handle and `NotLinked` | `decoy.oidc.email` | Medium |
| Passkey login | The ordinary answer | `decoy.passkey.resolved` | Critical |
| API credential presented (once per decoy, severity and client network partition per hour) | `Denied`, as for any unknown selector | `decoy.credential.presented` | Critical if the secret matches, else High |
| Session start with a valid proof | `Authentication.InvalidSession`; the session is revoked at once | `decoy.session.refused` | Critical |
| Session start with an invalid proof | The store's own refusal | `decoy.session.probe` | High |
| Product collision hook | Your ordinary answer | `decoy.collision` | High |
| Subject erasure of a decoy | As for a subject with nothing to erase; no decoy row changes | `decoy.erasure.attempt` (detail: the `ErasureId`) | High |
| Honeypot path | Your host's own answer | `honeypot.hits` | Low |
| Action ticket from another session or subject | A fresh challenge, or 404 when the resource is gone | `tasselli.action.ticket.foreign` | High |
| Consumed action ticket sent with another request | A fresh challenge, or 404 when the resource is gone | `tasselli.action.ticket.replay` | High |
| Action ticket with a known selector and the wrong secret | A fresh challenge | `tasselli.action.ticket.secret` | Medium |
| Action challenge locked by phrase mismatches | 429 `Authentication.ActionConfirmationLimit` | `tasselli.action.locked` | Medium |
| Action handler returned without consuming its ticket | The handler's own answer | `tasselli.action.unconsumed` | High |
| `X-Tasselli-Action-Expected` on an endpoint without an action (once per client network partition per hour) | 400 `Authentication.ActionConfirmationNotConfigured` | `tasselli.action.not-configured` (detail: the route pattern) | Medium |
| Challenge window reached for a subject and action | 429 `Authentication.ActionConfirmationLimit` | `tasselli.action.challenge.limit` | Low |
| Well-formed signature that fails for an enrolled device key, at step-up or login | 400 `Authentication.InvalidProof` | `tasselli.device-key.signature` | Medium |
| Device key id of another subject or client at step-up or login | 403 `Authentication.MethodUnavailable` | `tasselli.device-key.foreign` | High |
| Device key attestation evidence missing under `Required`, or rejected | 400 `Authentication.AttestationRejected` | `tasselli.device-key.attestation` | Medium |
| Device key attestation verifier throws, runs over its budget or returns an invalid verdict | 503 `Authentication.AttestationUnavailable` | `tasselli.device-key.attestation-unavailable` | Low |
| Account change without any account change proof in `FreshFactor` mode, from `SignalAfter` on | 401 `Authentication.AccountChangeProofRequired` | `tasselli.account-change.refused` | Low |
| TOTP code of a step-up past the limit of its session or subject (once per subject and hour) | 429 `Authentication.AttemptsExceeded` | `tasselli.step-up.limit` | Medium |
| Native authorization code redeemed to an ID token of another issuer or subject | The login already completed and stays; the tokens are dropped | `tasselli.provider-token.subject-mismatch` | High |
| A provider refuses the client authentication of a provider token revocation | A `Rejected` result with `ProviderError` `invalid_client` | `tasselli.provider-token.revocation-rejected` | Medium |
| The provider grant store deletes a grant it did not revoke, or finds a row it cannot read | The erasure, unlink or prune goes on; the row is deleted or kept as described | `tasselli.provider-token.abandoned` | Medium |
| A webhook delivery resolves to a non-public address for a URL that passed the check at create or change (once per subscription and hour) | The attempt is `Unreachable` and retried | `tasselli.webhook.address-refused` | Medium |
| A webhook subscription create or change refused for its URL (once per scope and hour) | 400 `Webhooks.InvalidUrl` | `tasselli.webhook.url-refused` | Low |
| An inbound webhook with a missing, malformed or wrong signature (once per receiver and client network partition per hour) | 401 `Webhooks.InvalidSignature` | `tasselli.webhook.receiver.signature-invalid` | Low |
| An inbound webhook with a valid signature and a timestamp outside the tolerance (once per receiver and hour) | 401 `Webhooks.InvalidSignature` | `tasselli.webhook.receiver.stale` | Low |
| A signed call of another service with a wrong signature or an unknown key id (once per caller and network of the sender per hour) | 401 `SignedCalls.Unauthorized` | `tasselli.signed-call.invalid` | Medium |
| A signed call with a right signature outside its time window (once per caller and network of the sender per hour) | 401 `SignedCalls.Unauthorized` | `tasselli.signed-call.stale` | Low |
| A key file of [signed calls](/tasselli-dotnet/0.41.0/en/signed-calls#change-a-key) has had a fault for an hour | The service goes on with the keys that it has | `tasselli.signed-call.keys` | Medium |

Notes:

- A correct decoy password takes the wrong-password branch. That is deliberate:
  a working session for a decoy is a member of a real tenant, and any
  authorization gap would expose data. The Critical signal is the value; the
  attacker learns nothing.
- The session start check (the backstop) lives in the session service that every
  route calls, after every factor, so a path the others missed still never
  yields a session. A direct call to the public service with a valid decoy proof
  revokes the session, throws `Authentication.InvalidSession`, never runs a
  post-login hook, emits no security event and raises `decoy.session.refused`.
  `POST /login` with a decoy id and a garbage proof gets exactly the answer and
  writes of a real user id and raises only `decoy.session.probe`.
- The reset-redeemed and email-link-redeemed rows cannot happen when every node knows decoys,
  because no link is ever issued to a decoy. They exist for a mixed fleet.
- Attempt limits are spent for a decoy exactly as for a real account.
- `decoy.*` and `honeypot.*` and `fab.*` are reserved rule prefixes. Your own
  rules use other prefixes, except `decoy.collision`.
- The `tasselli.action.*` rows are raised by [action confirmation](/tasselli-dotnet/0.41.0/en/action-confirmation#signals-and-metrics),
  not by decoys, and carry the action name as their detail.
- The `tasselli.access.*` signals come from
  [conditional access](/tasselli-dotnet/0.41.0/en/conditional-access#signals-and-metrics): policy denies, widened
  zones, unknown or dominant addresses, source block and country hits, a missing or late
  gate and dangling tenant zones. They carry no decoy or source partition.
- The `tasselli.device-key.*` signals are described under
  [device key signals](/tasselli-dotnet/0.41.0/en/intrusion-detection#device-key-signals).
- The `tasselli.provider-token.*` signals are described under
  [provider token signals](/tasselli-dotnet/0.41.0/en/intrusion-detection#provider-token-signals).
- The attempt seam, `IAuthenticationAttemptObserver`, is public. It is
  called for decoy matches only. An implementation runs on the request path,
  must not perform I/O and must be a singleton. A durable alert goes through
  `ISecuritySignalWriter` and a sink, never through an observer, because an
  observer is best effort and can lose a call.

### Device key signals

The [device key factor](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor) raises
four signals through `ISecuritySignalWriter`, when one is registered. Each is raised at
most once per subject and rule in a clock hour, per process, and is best effort: a broken
writer never changes the answer. The signal carries the subject key and a fixed detail text,
and never a key id, a client id or an address.

| Rule | Severity | Raised when |
| --- | --- | --- |
| `tasselli.device-key.signature` | Medium | A signature that parses as ASN.1 DER, but does not verify, is sent for an enrolled key at step-up or login |
| `tasselli.device-key.foreign` | High | A step-up or login begin names a key id that exists but is not this session's: on another client of the subject, or on another account |
| `tasselli.device-key.attestation` | Medium | The attestation evidence of an enrollment is missing under `Required` or rejected by the verifier |
| `tasselli.device-key.attestation-unavailable` | Low | The attestation verifier of an enrollment throws, runs over its budget or returns an invalid verdict; the `Authentication.DeviceKeyAttestationUnavailable` audit row is written once per failed request |

A genuine platform key never produces a well-formed failing signature, so the first rule
points at a modified client or a mismatched key store. The second needs a client that knows
a key id it does not own. A key id that nobody holds is not foreign: it answers 403
`Authentication.MethodUnavailable` with no signal. A verifier that fails or times out is an
outage, not a rejection, and raises no signal. The matching audit codes and counters are in
[the native app guide](/tasselli-dotnet/0.41.0/en/native-app#read-what-the-server-records).

### Device key approval signals

[Approvals](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
raise three signals, under the same rules as the device key signals: at most once
per subject and rule in a clock hour, per process, best effort, with no approval
id, number or key id.

| Rule | Severity | Raised when |
| --- | --- | --- |
| `tasselli.device-key-approval.reported` | High | The person refuses a request with "This wasn't me". The detail names the country of the request when the host [looks it up](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key) |
| `tasselli.device-key-approval.mismatch` | Medium | The last wrong number refuses a request |
| `tasselli.device-key-approval.foreign` | Low | An app session names the approval of another subject. The signal carries the subject of the session that acted, not the owner of the code |

`reported` means that someone else very likely has the person's password or
session: see
[approve a browser request with a device key](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
for what to do. A `begin` with a key id of another client or account raises
`tasselli.device-key.foreign`, and a failing signature
`tasselli.device-key.signature`, as at step-up.

### Account change signal

In `FreshFactor` mode (see
[require a fresh factor for account changes](/tasselli-dotnet/0.41.0/en/strong-authentication#require-a-fresh-factor-for-account-changes)),
`tasselli.account-change.refused` (Low) is raised when a password change, an
enrollment, a removal or new recovery codes come for a subject with a factor
without any account change proof: the pattern of a stolen session cookie. A
weak or old proof does not raise it. It is raised at most once per subject in
a clock hour, per process, through `ISecuritySignalWriter` when one is
registered, with the subject key and a fixed detail text. It stays off while
`TasselliAccountChangeOptions.SignalAfter` is null and is suppressed before
that instant: set it once every client sends the proof, or each client that
is not yet updated raises it on every change.

### Provider token signals

[Keeping and revoking provider tokens](/tasselli-dotnet/0.41.0/en/oidc-login#keep-and-revoke-provider-tokens)
raises three signals through `ISecuritySignalWriter`, when one is registered. All are best
effort: a broken writer never changes the outcome. The detail text is `provider=` and the
provider id (the third signal adds ` reason=` and a code), and never a token, a code, a
client id or a subject. The writer's own
[deduplication and caps](/tasselli-dotnet/0.41.0/en/intrusion-detection#deduplication-and-caps) still apply.

| Rule | Severity | Raised when |
| --- | --- | --- |
| `tasselli.provider-token.subject-mismatch` | High | A native authorization code, redeemed at the provider, returns an ID token whose issuer or subject differs from the validated native ID token. Raised for each occurrence; the counter outcome is `mismatch` |
| `tasselli.provider-token.revocation-rejected` | Medium | A provider rejects the client authentication of a revocation with `invalid_client`. Raised at most once per provider in any rolling hour, per process |
| `tasselli.provider-token.abandoned` | Medium | [The grant store](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants) deleted a grant it did not revoke, or the pruner found a row it cannot read. The `reason` is `unsupported` (the provider cannot revoke, or the client can no longer authenticate), `exhausted` (the unlink or unbound-row attempts ran out), `erasure` (`DeleteUnrevokedOnErasure`) or `unreadable` (a row that cannot be decrypted, deleted by an erasure or kept by the pruner). Raised for each row, with the subject key when the row was bound |

The first rule points at a code injected from another account: the request carried a
valid ID token for one person and a code for another. Tasselli drops the tokens, and the
login that already completed stays, because it rests on the validated ID token alone. A
host that sees it for its own app should also check that the app sends the code of the
same Sign in with Apple call as the identity token. The second rule is an operations
signal, not an attack: an expired or rotated client secret, or a client id the provider
does not know, as for an Apple secret JWT that is past its lifetime. Apple answers 200
for a client id that exists in the same team but is the wrong one, so that mistake raises
nothing; send the `OAuthClientId` you stored unchanged. The matching counters are in
[the observability guide](/tasselli-dotnet/0.41.0/en/observability#provider-token-counters).

## Add honeypots

A honeypot route is a path no honest client requests. The middleware records the
hit, then calls the next middleware, so your host's own not-found handling
answers and the response is the same as without the middleware.

```csharp
app.UseTasselliHoneypots(options =>
{
    options.TrustedClientAddress = true;
    options.IgnoredSources = ["ip:203.0.113.7"];
});
```

Place it after the middleware that resolves the client address
(`UseBffClientIp` or the forwarded-headers middleware).

| Option | Default | Meaning |
| --- | --- | --- |
| `Paths` | see below | Exact paths, or prefixes ending in `*`, case-insensitive; repeated and trailing slashes are ignored, and `%2F` counts as a slash |
| `TrustedClientAddress` | `false` | You confirm the client address is the real client's |
| `MaxTrackedSources` | 10,000 | Sources tracked per node, least recently used evicted |
| `Window` | 10 minutes | The sliding window of the threshold |
| `Threshold` | 3 | Hits per source in the window before budgets are spent |
| `AggregateWindow` | 1 hour | The window of `honeypot.hits` per source and of the global summary |
| `IgnoredSources` | none | Network partitions never counted |

The default paths are `/.env`, `/.git/config`, `/.git/HEAD`, `/wp-admin*`,
`/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin*`, `/.aws/credentials`,
`/server-status` and `/actuator/env`. Setting `Paths` replaces the list.

- Startup throws when a path matches an endpoint that is already mapped. Fallback
  and catch-all endpoints are ignored: on a single-page app, a honeypot request
  falls through to the app shell like any other unknown path.
- Endpoints you map **after** `UseTasselliHoneypots` are checked once the
  application has started. A conflict found then is **sticky**: Tasselli logs a
  critical message and every request fails until you restart with the conflict
  fixed. Map your endpoints before you call `UseTasselliHoneypots`, or keep the
  honeypot paths clear of anything you map later.
- Hits are counted in memory, per node, with no database write. With N nodes
  behind a load balancer a source can reach N times `Threshold` hits before every
  node flags it.
- With `TrustedClientAddress`, a source that crosses `Threshold` makes a
  background worker spend its network login budgets, once per source and window,
  through the keys of `LoginNetworkKeys` (registered by `AddTasselliIdentity`).
  A client behind a shared address (a corporate NAT) shares that budget, the
  same exposure as failed logins today. Leave the option `false` when a proxy you
  do not trust sits in front: hits then go to one global aggregate and spend
  nothing.
- Signals are `honeypot.hits` (Low), once when a source first crosses the
  threshold in an aggregate window, and an hourly global summary, `honeypot.summary`. A honeypot
  never raises a High or Critical signal and is not meant to page anyone.

## Test with the drill

The drill fires every drillable rule through your real pipeline in a test
environment and waits until each alert is delivered to every routed sink. Run it
in CI or before a release to prove that the whole path works, including the last
step into your sink. Read [the drill guide](/tasselli-dotnet/0.41.0/en/security-drill) before you register it:
it refuses to run in production, but the gate is your configuration.

## Operate

### Handle an alert

Treat a Critical alert as an incident. A decoy that is attempted tells you that a
dump or a secrets file is in someone's hands, or that a person is browsing raw
rows. The alert carries the rule, severity, placement, count, and (when the sink
includes it) the source address. The decoy's entry id is inside the sealed
signal, not in the alert.

For each rule, ask what legitimately touches a decoy: an administrator working
from raw query results, a script run against production data copied to a test
system, a deployment tool reading a planted file. Each such case is itself a
finding, and a case you cannot explain is an intrusion.

### Deduplication and caps

Alerts are deduplicated per decoy and source for one hour, and `honeypot.hits`
per source for one hour. The first alert is immediate; later hits raise the count
of that alert. At the end of the window, Tasselli sends an **update alert**
with the total count when it grew. An update alert reports the window end as
`lastSeenAt`: the marker keeps no exact time. The count stops at 2,147,483,647,
the largest number its column holds, and later signals are stored as usual.

The severity is part of the key, so a signal more severe than the first one of
the hour raises an alert of its own. A signal that has no placement, no source and
no decoy, such as a device key report, is grouped by its account: each account
raises its own alert.

The rules marked "once per client network partition per hour" store one signal
per clock hour on each node, so the count of their alert does not grow with
repeats. For a decoy credential and the expected action header, a node follows
4,096 of these signals an hour. Past that, networks it has not seen yet share one
signal per rule, and per decoy and severity, until the hour ends: the first use of
a planted credential is reported even then. Inside a drill run every use of a
decoy credential is signalled.

Caps keep a flood from filling your outbox or your inbox. Each class has its own
hourly counter, so one class never consumes another's quota:

- per source, `MaxAlertsPerSourcePerHour`;
- per placement, `MaxAlertsPerPlacementPerHour`, so one attacker cannot exhaust a
  global cap across tenants;
- per decoy, `MaxSourcesPerDecoyPerHour` individual alerts, then one summary;
- per rule, for signals that name only an account: a tenth of the cap of the severity,
  so 20 alerts of a High rule, then one summary. Update alerts without a placement and
  a source have a counter of their own with the same limit. One such rule alone cannot use up the
  alerts of its severity;
- per severity: Info and Low 60 each, Medium 120, High 200 and Critical 200;
- per drill run, `MaxDrillAlertsPerRun`, which never touches production counters.

Caps are counted per severity as well, so one source can raise up to five times
`MaxAlertsPerSourcePerHour` across the severities. They are exact on one node and
**soft across nodes**: nodes count independently, so a fleet can exceed a cap by
a small multiple before the counters converge.

A suppressed signal is still stored. One `tasselli.alerts.suppressed` summary per hour
and severity reports the count, and summaries are exempt from every cap. A
queue is bounded per severity, so a Low flood cannot starve a Critical alert.

### What a database dump shows

Detection tables hold no exact time and no readable identifier. A row keeps an
hour bucket in clear, HMAC tags that change with every bucket, a random id and
an AES-GCM sealed body that holds the exact time, rule, severity, source, subject
key, actor key and detail. Every signal row has the same size, whatever the rule.
Each signal takes one of eight subject tags of its bucket at random, so the
signals of one subject in an hour spread over several tags, and the placement
tag is random. A dump tells a thief how many signals exist in a given hour, and
the anonymity set is the number of failed authentications in that hour. On a product with few failures per hour
that set is small, and the counts that remain in clear can make it smaller (see
the residual weaknesses of the threat model).

A separate database, with its own credentials, keeps these rows out of a dump of
your identity database and out of reach of a thief with live read access. It is
recommended, not required. Tasselli logs a warning once when both contexts use
the same database.

### Rotate the detection key

The detection key has **no retired-key support**. Rotating it makes every row
sealed under the old key unreadable: signals and deliveries cannot be decrypted,
the eraser cannot find a subject's old tags, and a delivery that is still pending
fails as unreadable. Plan the rotation like a purge:

1. Wait until no delivery is pending, or accept that pending alerts are lost.
2. Deploy the new key to every node at once. Nodes that still hold the old key
   write rows that the new key cannot read.
3. Delete the rows of `security_signals`, `security_alert_markers` and
   `security_alert_deliveries` sealed under the old key, or let the retention job
   remove them as they expire. They are unreadable either way.

If a data-subject erasure request covers a period before a rotation, delete the
old rows instead of relying on `ISecuritySignalEraser`.

A rotation, or any purge of signals, has a side effect on the decoy sweep. After a
restart the sweep reads one `SignalRetention` window of `authentication_audit` and
raises a signal for each decoy failure that has no matching signal. Signals that
the new key cannot read, or that you deleted, match nothing, so the first sweep
after the restart raises `decoy.login.attempt` again for every decoy failure still
inside the window. The caps and the deduplication bound the alerts, but expect a
burst. Rotate when the window holds few decoy failures, and tell your responders.

### Rotate the decoy key

The decoy key can be rotated, because the registry keeps old keys until
`RekeyAsync` re-encrypts every shard. Planted secrets and decoy values are
inside the registry and survive the rotation.

1. Pause provisioning and retirement: do not call `EnsureAccountsAsync`,
   `IssueCredentialAsync` or `RetireAsync`. A job claim that overlaps a rekey can
   duplicate an entry for a moment and heals itself, but avoid it.
2. Set the new key as `DecoyOptions.Key` and move the old one to `RetiredKeys`.
   Deploy to every node and wait for every node to run for at least one
   `RefreshInterval` on the new configuration.
3. Call `IDecoyProvisioner.RekeyAsync` once, on one node. It refuses when the
   node itself started less than one `RefreshInterval` ago, and it returns only
   after it reads every shard back under the current key; otherwise it throws
   `Detection.RegistryConflict`. Keep the old key retired and call it again.
4. After it returns, deploy a configuration without the old key.

A writer refuses to write a shard that is under a key it neither holds as
current nor as retired, so a node that missed step 2 cannot overwrite the new
data.

### Export the escrow and recover from a lost key

Export the registry on a schedule and after every provisioning run you care
about. The file is encrypted to `EscrowRecipients`, never to the decoy key:

```csharp
await using FileStream output = File.Create("decoy-registry.escrow");
await provisioner.ExportRegistryAsync(output, cancellationToken);
```

If the decoy key is lost, nodes can no longer recognize decoys: a shard that
fails to decrypt is kept at its previous snapshot (none after a restart), logged
as a warning and counted on `tasselli.detection.registry_reloads` with outcome
`failed`. A node that restarts without the registry treats every decoy as an
ordinary account, and a decoy with a cracked password (`Crackable`) could then
receive a session. So act before you restart nodes, in this order:

1. Decrypt the latest escrow export with the private key of a recipient:

   ```csharp
   using ECDiffieHellman recipient = ECDiffieHellman.Create();
   recipient.ImportFromPem(File.ReadAllText("escrow-private.pem"));

   ImmutableArray<DecoyEntry> entries = DecoyRegistryEscrow.Decrypt(
       File.ReadAllBytes("decoy-registry.escrow"),
       recipient
   );
   ```

   `Decrypt` returns every entry, planted secrets included, so you know which user
   rows exist and which secrets you planted.
2. Delete the product rows of every account entry and of every credential entry,
   through your own `IDecoyAccountWriter.DeleteAsync` and `DeleteCredentialAsync`,
   and revoke each decoy's outstanding one-time intents with
   `OneTimeIntentService.RevokeForSubjectAsync(subject, null)`. You cannot use
   `RetireAsync`: it needs the registry you lost.
3. Delete every row of `security_decoy_registry` and set a new decoy key. With an
   empty table the 64 shards are created again at start.
4. Restart the nodes and provision a new set of decoys. Plant new credentials: a
   thief who holds an old planted secret can still present it, and it no longer
   fires.

An escrow file has **no sender authentication**: anyone who holds the public
key can write a valid file. Trust only a file you exported yourself and moved
over a channel you trust, and treat the plaintext as a secret.

### Retire a decoy

`RetireAsync(entryId)` marks the entry retiring, revokes the decoy's one-time
intents (so a link mailed by a node that does not know decoys cannot redeem), deletes
the product rows in reverse order of creation, and removes the entry. A store
that cannot revoke by subject counts the call on
`tasselli.detection.retire_revocation_unsupported` and retirement continues.
A retired decoy is gone: a later attempt on its login is an ordinary failed login.

### The decoy sweep

The queue loses signals that were not yet written when a process crashes. For the
password path the row of `authentication_audit` is durable, so a sweep recovers
the loss: every 5 minutes it reads the decoys' `Authentication.PasswordRejected`
rows after its high-water mark, matches each
against the stored signals by tag (including the neighbouring bucket within 5
seconds of a boundary), and writes `decoy.login.attempt` (High, never Critical)
for a row without a signal. The recovered count is
`tasselli.detection.sweep_recovered`. The sweep recovers only
`PasswordRejected` rows. Email-link and reset requests and credential
presentations write no such row (a refused email link writes an
`Authentication.EmailLinkRejected` row, which the sweep does not read), so their
loss window remains.

The sweep reads with `AccountKey IN (...)` over the decoys' account keys in
chunks of 1,000 and the existing `(AccountKey, OccurredUtcTicks)` index:
40,000 decoys cost 40 queries per pass. With one identity database per tenant,
the sweep costs one pass per tenant database, so **T tenants and K decoys each
cost `T x ceil(K/1000)` queries per pass**. Keep K per tenant small in that
shape. It needs an `IDbContextFactory<TIdentityContext>` or a catalog (see below).

### Database per tenant

When each tenant has its own identity database, the registry stays in the
detection database, the account writer creates rows in the tenant database and
the sweep visits every tenant database. Give it the list:

```csharp
builder.Services.AddTasselliDetectionDatabases(new TenantDatabaseCatalog());

public sealed class TenantDatabaseCatalog : IDetectionDatabaseCatalog
{
    public async IAsyncEnumerable<string> TenantKeysAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        foreach (string tenant in await LoadTenantKeysAsync(cancellationToken))
        {
            yield return tenant;
        }
    }

    public ValueTask<DbContext> CreateIdentityContextAsync(
        string tenantKey,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<DbContext>(CreateContextFor(tenantKey));
}
```

The sweep disposes each context. A one-database shape needs no catalog.

### Retention

`SignalRetention` (default 180 days) bounds signals. A background job purges
signals and markers by their expiry bucket, every 10 minutes and in bounded
batches. Finished deliveries (delivered or failed) go one day after their
creation bucket, because their sealed body holds the source address. Pending
deliveries are bounded by the caps and by `MaxDeliveryAge`.

### Erase a person's data

An attacker's address is personal data. A real person can also be the subject of
a signal: the signals your host writes through `ISecuritySignalWriter` for that
person. The [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure) runs this step for you; to
call it alone:

```csharp
SecuritySignalErasure erased = await eraser.EraseSubjectAsync(
    subject,
    actorKeys: ["staff-ada"],
    cancellationToken
);
```

`ISecuritySignalEraser.EraseSubjectAsync` computes the subject's tags for every
bucket inside the retention (the eight slot tags and the single tag of rows stored
before slot tags), reads the matching signals in chunks of at most 1,000 tags,
paged by key, and first removes source and detail from every delivery of the
alerts those signals raised, in any state. Then it **deletes** the subject's
signals. Signals that fail to decrypt are counted `Unreadable` and left. The
named actor keys are removed from every other signal inside the retention,
which decrypts each of them. The result counts rows deleted, rows redacted
(deliveries and actors) and unreadable rows; a second call finds nothing more.

The call first asks the decoy catalog, after reloading it on this node, whether
the subject is a decoy. When the catalog cannot answer (the first load has not
finished, the reload throws, or a shard fails) the call throws
`Detection.DecoyCheckUnavailable` before any write. For a **decoy's** subject the
signals are intrusion evidence, so they are kept with their rule, severity and
time, and only source, detail and actor are removed. A real person who tripped a
decoy is a data subject, but the signals carry the decoy as their subject, so
that person's source address and actor key sit in signals keyed to the decoy:
erase by the decoy's subject to remove them, which also clears every other
attempt on that decoy, or let `SignalRetention` bound them.

Source addresses inside other signals are not erasable by subject; they are
bounded by `SignalRetention` and, when you set it, `SourcePrecision = Truncated`.
Signals still queued in memory on any node are written after the call: run it
again after `FlushInterval` plus your longest node clock skew.

### Run several nodes

Every node runs the signal queue, the dispatcher and the sweep. The dispatcher
leases each delivery by a compare-and-swap, so two nodes never deliver the same
row at the same time, and a lease that expires while a sink still works lets
another node send it again: make your receiver idempotent on the alert `id`. A
dispatcher that finds nothing to deliver polls every second at first, then waits
longer up to 15 seconds, or until the next retry or lease expiry when that comes
sooner, but never less than a second. It is
woken at once by an alert its own node commits; an alert another node commits
waits at most 15 seconds for this one. The
registry is sharded in 64 rows and each node reloads changed shards every
`RefreshInterval`, so a new decoy is recognized on every node within one
interval. Honeypot counting, the mail digest limit and the caps are per node, as
this guide notes where they appear.

## Privacy and legal

- Attacker data is personal data under the GDPR. The legal basis is yours to
  choose and state in your privacy notice. Art. 6(1)(f) with recital 49, the
  security of your network and information, is the usual one.
- Network partitions are stored only inside sealed bodies, for `SignalRetention`.
  Set `SourcePrecision = Truncated` when you do not need the host part. A webhook
  sends the source only with `IncludeSourceAddress`, and a mail never does by
  default.
- Tasselli derives no location from an address by itself. On a host that registers an
  `IApproximateLocationResolver`, the signal of a refused device key approval names the
  country.
- Decoy personas are generated. Never put the name of a real person in a persona
  source.
- `TenantDomain` places fake identities in data your customer controls. You need
  the customer's agreement, in the contract or the data processing agreement,
  before you enable it for that tenant, and Tasselli cannot check that you have
  it. Mail that reaches a decoy address on a tenant domain is seen by the tenant,
  for example by a catch-all rule.
- A decoy is not a data subject: it needs no export, no erasure and no consent.
- No secret, password, token or full login appears in any log or metric, and
  `ToString` is redacted on every record.

## Threat model

| # | Threat | Detected by | Limit |
| --- | --- | --- | --- |
| T-1 | A database dump, then use of an account from it | A decoy attempt (High), a cracked decoy password (Critical, opt-in) | A thief who uses only real accounts; decoy density sets the odds |
| T-2 | A dump and offline cracking | `decoy.login.verified` | Only with `Crackable`, and only against a dictionary-plus-rules attacker |
| T-3 | A leaked secrets file, CI variable, repository or backup | `decoy.credential.presented` | Only where you planted a decoy credential |
| T-4 | An insider or a stolen staff session acting on data | `decoy.staff.*`, `decoy.collision` | An insider who holds the keys |
| T-5 | Internet scanning | Honeypot aggregates (Low) and the network limits | Not an alert |
| T-6 | Compromise of the application host: memory, environment, secret store | Not by deception. Alerts already delivered survive | Stated residual risk |
| T-7 | Dump correlation of detection rows with `authentication_audit`, and live read access watching for writes | Exact times only sealed, hour buckets in clear, per-bucket tags, random ids, a separate database | A dump shows the signal count of a bucket and the other counts listed under the residual weaknesses; on a shared database a row appearing is visible live |
| T-8 | Alert flooding | Per-severity queues, caps per source, placement, decoy, severity and, for signals that name only an account, rule, with a second counter for the update alerts; exempt summaries, the mail digest with a count of its own for Critical alerts | Enough different sources, placements or decoys can fill the cap of one severity; what is over it is stored and reaches you as one summary |
| T-9 | Suppression by deleting pending rows or altering the counters of the caps | Delivery within seconds; the sweep re-creates password-path signals; the summary is exempt from the caps | The window before delivery. Whoever writes to the detection database is trusted: with an altered counter a new alert, a Critical one too, is only part of the summary |
| T-10 | A forged webhook | Signatures, a timestamp window, id memory | Theft of the secret (T-6) |
| T-11 | Fingerprinting decoys | Same answers, timing and limits as real accounts; your id format; policy-compliant passwords; `PasswordSet` rows under your system actor key; spread creation | The residual tells below |
| T-12 | A tenant administrator enumerating decoys | Exclusion from your lists, an unchanged collision answer plus an alert, no domain-level rejection, deception alerts not routed to tenants | An administrator holding a dump is T-1 |
| T-13 | A honeypot used to lock out a shared address | One budget acquisition per source and window, only with `TrustedClientAddress` | The same exposure as failed logins |
| T-14 | The drill against production | The gate, a map-time refusal, a request-bound token with replay memory | A production host configured as `Development` and given the drill key |
| T-15 | A key stored in the dumped database | Keys only from your secret store | Operator error |
| T-16 | A mixed fleet with a node that does not know decoys | `Crackable` and `TenantDomain` refused until `AllNodesConfirmed`; the session start check on nodes that know decoys | A node that does not know decoys can still grant a session for a cracked decoy if you confirm wrongly |

### Residual weaknesses

These are known and accepted. Plan around them:

- **Whole-table deletion or rollback of the registry.** Deleting every row of
  `security_decoy_registry`, or restoring an old copy, followed by a restart of
  every node, makes the decoys unknown and cannot be detected without a reference
  outside the database. The escrow export is that reference: compare the registry
  with your latest export after any database incident. The
  [recovery after a restore](/tasselli-dotnet/0.41.0/en/recovery-after-restore) does not do this for you. Before every node
  restarts, a rollback is also invisible to the nodes that already hold the
  snapshot.
- **A second-factor row in a mixed fleet.** A valid decoy second-factor code
  writes `Authentication.Verified` instead of a rejection and may advance the
  last accepted step. It needs a continuation for a decoy, which a fleet that knows decoys
  never creates, so it is reachable only in a mixed fleet.
- **Counts left in a dump.** Slot tags spread the signals of one subject only
  within one bucket: the row count of a tag no longer repeats the subject's
  failed logins, but the hour bucket stays in clear. Tasselli's rules are decoy,
  honeypot and summary rules, so unless your product writes signals of its own,
  the number of signal rows in a bucket is the number of decoy attempts in that
  hour plus any honeypot and summary rows. In an hour without those rows, the
  accounts whose failed logins add up to that number include the decoy, and when
  only one such set exists it names the decoy. The number of distinct tags in a
  bucket is clear as well, a subject with one signal in a bucket has a tag with
  one row, and rows stored before slot tags keep one subject tag per subject and
  bucket, and a placement tag keyed by placement and bucket, until
  `SignalRetention` purges them. The deduplication marker of an alert keeps the
  hit count of one decoy and source in that hour, which repeats the failed
  logins of that decoy from one source: a known limitation.
  Someone holding a dump of the detection tables and a dump of the identity
  database can match these counts to the failed logins per account key in the
  same hour, and a count that is unique in that hour names the decoy account.
  When the detection tables share the identity database (the case of the
  startup warning), one dump is enough. Keep the detection tables in a separate
  database with its own credentials.
- **Decoy timing on the API credential path.** A planted credential is refused
  after the same hashing and comparisons as an unknown or wrong one, but its
  request also reports the attempt and queues a signal. Measured on loopback
  over one keep-alive connection, with about 10,000 requests per arm, the
  refusal of a planted credential took 0.5 to 0.9 microseconds longer at the
  median (around 51 to 61 microseconds per request), a difference a statistical
  test detects at that sample count. Network jitter is usually far larger, but
  an attacker who can send many requests from close to the host could tell a
  planted credential apart. Every request that measures it presents the planted
  secret and raises `decoy.credential.presented`.
- **Password timing differences follow the account.** A wrong or correct
  decoy password, answered like a wrong one, runs the same statements as a wrong password for a
  real account: three attempt-limit locks and updates, the account and password
  reads, one Argon2id verification against the stored hash and one
  `Authentication.PasswordRejected` row. It adds only an in-memory queue write.
  Small differences between two particular accounts, tens of microseconds on a
  login of about 5 milliseconds (SQLite, loopback, one keep-alive connection),
  followed the account when the decoy and real roles were swapped, and also
  appeared between two ordinary accounts. They are not a decoy tell: decoy user
  ids and logins use your own format, so their rows are stored like those of any
  real account.
- **`xmin` ordering on a shared PostgreSQL database.** PostgreSQL stamps every row
  with its transaction id, which orders rows across tables even though Tasselli
  stores no exact time. A reader with live access or a file-level copy of a shared
  database can pair a signal with a failed login by that order. A separate
  database removes it.
- **The `Sink` column.** It is stored in clear, so routing by severity tells a
  reader the severity of a delivery.
- **A decoy impersonation costs two extra reads.** Staff impersonation of a decoy
  target reads the principal twice more than a refused real target does. Only
  staff reach it, and the difference is accepted.
- **Soft caps and per-node counters.** The alert caps, the honeypot threshold and
  the mail digest limit are per node.
- **A replayed decoy session** raises `decoy.session.probe` (High) instead of
  `decoy.session.refused`, so it under-reports its severity.
- **The router.** A router that does I/O or blocks stalls the flush transaction
  and delays every alert. Tasselli cannot check it.
- **A valid-proof session start.** The decoy keeps a `SessionCreated` and a
  `SessionRevoked` row a few milliseconds apart, and the valid-proof answer
  differs from a path that never reaches the backstop. Both are last-resort tells,
  accepted because the alternative is a session for a thief.
- **The crash window.** Signals not yet written are lost on a crash; only the
  password path is recovered.

### Residual tells

A thief who holds a dump and studies it carefully can still distinguish a decoy
in these cases:

- A decoy never logs in: it has a `PasswordSet` row and never a `SessionCreated`
  row. Real staff-created accounts that were never activated look the same.
  Products without such accounts should not use decoy accounts, or accept the tell.
- Decoys are created by a job. `ProvisionSpread` blends the timing with ordinary
  account creation only where accounts are created regularly.
- The actor key of the `PasswordSet` row, when your product has no system-created
  accounts.
- On `OperatorDomains`, the login domain, inside a business tenant.
- The name and the owner of a planted credential's row, unless your
  [account writer](/tasselli-dotnet/0.41.0/en/intrusion-detection#provision-decoys-and-plant-credentials) replaces
  them.
- Tasselli offers no simulated activity. Fake logins would write misleading
  rows into a validated audit trail.

A decoy never replaces your own controls. It is a tripwire, and a tripwire is
useful only if somebody reads the alert.

## Errors and metrics

Detection errors:

| Code | Cause |
| --- | --- |
| `Detection.KeyMissing` | A detection, decoy or retired key is missing or shorter than 32 bytes |
| `Detection.DomainRefused` | A `TenantDomain` placement resolved to a public mail domain |
| `Detection.InvalidPlacement` | A placement key outside `[a-z0-9._-]{1,128}` |
| `Detection.PlacementFull` | The placement already holds `MaxPerPlacement` decoys |
| `Detection.RegistryConflict` | A registry shard kept changing under concurrent writers, or a rekey ran too early or found a shard under another key |
| `Detection.ExclusionTooLarge` | The global exclusion list exceeds `MaxGlobalExclusion` |
| `Detection.CrackableUnavailable` | Too few crackable candidates pass your password policy |
| `Detection.NodesNotConfirmed` | `Crackable` or `TenantDomain` without `AllNodesConfirmed` |
| `Detection.PaddingRequired` | Email-link login or password reset runs with a zero minimum duration |
| `Detection.DrillRefused` | The drill is disabled or the environment is not allowed |
| `Detection.DrillFailed` | A drill run did not see every expected alert delivered |
| `Detection.DecoyCheckUnavailable` | The signal eraser could not confirm whether the subject is a decoy; nothing was erased |

The meter `Tasselli.Detection` publishes:

| Instrument | Meaning |
| --- | --- |
| `tasselli.detection.signals` | Signals taken from the queue to be written, by severity and rule class |
| `tasselli.detection.signals_dropped` | Signals refused because the queue was full or they were invalid |
| `tasselli.detection.alerts_suppressed` | Alerts suppressed by a cap, by cap class |
| `tasselli.detection.deliveries` | Delivery attempts, by sink and outcome |
| `tasselli.detection.delivery_lag` | Seconds from an alert's creation to its delivery (histogram) |
| `tasselli.detection.honeypot_hits` | Requests to honeypot paths |
| `tasselli.detection.registry_reloads` | Registry shard reloads, by outcome (`reloaded`, `failed`) |
| `tasselli.detection.sweep_recovered` | Decoy attempts recovered by the sweep |
| `tasselli.detection.retire_revocation_unsupported` | Retirements whose store cannot revoke intents by subject |

The meter `Tasselli.Authentication` adds
`tasselli.authentication.attempt_observer_failures` (observers and catalog
lookups that threw), `tasselli.authentication.decoy_revoke_failures`
(decoy sessions the session start check could not revoke; the login was refused
anyway) and `tasselli.authentication.undecodable_totp_secrets` (TOTP
verifications refused because the stored secret is not valid Base32). Action confirmation adds `tasselli.action.challenges`,
`tasselli.action.verifications` and `tasselli.action.consumptions`, each tagged with the
action and, respectively, the reason, the outcome and the status (see
[confirm a sensitive action](/tasselli-dotnet/0.41.0/en/action-confirmation#signals-and-metrics)). Conditional
access adds the `tasselli.access.*` counters (see
[signals and metrics](/tasselli-dotnet/0.41.0/en/conditional-access#signals-and-metrics)). Device keys add
`tasselli.device_key.enrollments` and `tasselli.device_key.verifications` (see
[device key counters](/tasselli-dotnet/0.41.0/en/observability#device-key-counters)).

The metrics never carry a source, a login, a subject or a decoy rule: the rule
tag is `deception` for every `decoy.*` rule, so a metrics backend is not an
oracle for decoys. Alert on a non-zero `registry_reloads` with outcome `failed`,
on a non-zero `decoy_revoke_failures`, on a growing `delivery_lag`, on
deliveries with a failed outcome, and on `signals_dropped`.

Next: [prove it with the drill](/tasselli-dotnet/0.41.0/en/security-drill), then
[the audit trail](/tasselli-dotnet/0.41.0/en/audit-trail) and [the access context](/tasselli-dotnet/0.41.0/en/access-context).
