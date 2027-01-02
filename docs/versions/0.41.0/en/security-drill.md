# Prove your alerts with a security drill

Use the security drill to check, in a test environment, that every detection
rule you rely on reaches your sinks. The drill fires each drillable rule through
your real HTTP pipeline, waits until each alert is delivered to every routed
sink, and returns a report. Run it in CI and before a release: an alert path
that was never exercised is an assumption.

The drill needs [intrusion detection](/tasselli-dotnet/0.41.0/en/intrusion-detection) registered with
alerts and, for the account rules, decoys. It exists only inside a gate: it
refuses to run, and its route refuses to map, outside a test environment.

## What the drill does

A run has an id (a GUID you choose) and fires, in this order:

- `decoy.login.attempt` and `decoy.login.verified`, with a password login of the
  drill's own decoy account;
- `decoy.email-link.request` and `decoy.reset.request`;
- `decoy.staff.reset` and `decoy.staff.impersonation`, the staff steps;
- `decoy.credential.presented`, through the bearer scheme and the
  client-credentials exchange;
- `decoy.session.refused`, through a direct session start with a proof the drill
  mints for its decoy, and `decoy.session.probe`, through `POST /login` with the
  drill decoy's id and a garbage proof;
- `decoy.collision`, through a direct call of `ISecuritySignalWriter` that
  stands for your collision hook;
- `honeypot.hits`, through requests to a honeypot path.

It waits, up to `DrillOptions.DeliveryTimeout`, until each of these alerts is
`Delivered` for every sink the router chose. Then it runs the cap step, which
exceeds the drill's own small per-run cap with a drill-only rule and waits for
the cap summary. The report names that step `tasselli.drill.cap`. Last, it waits for
the cap step's own deliveries to finish, so no sink is left mid-send when the
rows are deleted.

A run therefore lasts up to about three times `DeliveryTimeout` plus the
cleanup. A run raises about `DetectionOptions.MaxDrillAlertsPerRun` alerts, each
to every sink, so a mail sink sends about that many `[DRILL]` mails per run. Runs
do not overlap: a host runs one drill at a time.

Some rules cannot be drilled and are covered by Tasselli's tests only:
`decoy.second-factor.attempt` (no continuation exists for a decoy),
`decoy.email-link.redeemed` and `decoy.reset.redeemed` (no link is ever issued to
a decoy), `decoy.oidc.*` (it needs a provider) and `decoy.passkey.resolved` (it
needs a private key).

## Know the gate

The drill runs only when `DrillOptions.Enabled` is `true` **and** the host
environment name is `Development` or is listed in
`DrillOptions.AllowedEnvironments`.

- `Production` in `AllowedEnvironments` is always an error, even where the gate
  would be closed.
- `AddTasselliSecurityDrill` outside the gate registers nothing and does not
  throw, so the same startup code can run in every environment.
- `MapTasselliSecurityDrill` outside the gate throws `Detection.DrillRefused`.
  Call it only behind your own condition (the same environment check), so a host
  outside the gate does not fail at start.
- A drill call on a host whose gate is closed refuses with
  `Detection.DrillRefused`, and the route answers `404`.
- Inside the gate, the drill's decoy is created by the drill itself and its
  password is held in the drill's registry entry. The drill's decoys are
  reachable only inside the gate.

The gate is your configuration. A production host that is misconfigured as
`Development` and given the drill key would run the drill. Do not give a
production host a drill key.

## Register the drill

Create a drill key: at least 32 random bytes, kept in your secret store, separate
from the detection and decoy keys.

```csharp
builder.Services.AddTasselliSecurityDrill(options =>
{
    options.Enabled = true;
    options.Key = [.. Convert.FromBase64String(builder.Configuration["Drill:Key"]!)];
    options.AllowedEnvironments = ["Staging"];
});

app.MapTasselliSecurityDrill();
```

| Option | Default | Meaning |
| --- | --- | --- |
| `Enabled` | `false` | Turns the drill on, inside the gate |
| `Key` | none | The drill token key, at least 32 bytes |
| `AllowedEnvironments` | none | Environment names besides `Development`; never `Production` |
| `DeliveryTimeout` | 60 seconds | How long a run waits for every expected alert |

`AddTasselliSecurityDrill` registers `ISecurityDrill` and a startup filter, both
inside the gate only. `MapTasselliSecurityDrill` maps the route that the
`tasselli-drill` tool calls.

### The route

`MapTasselliSecurityDrill` maps `POST /security/drill`
(`SecurityDrillRegistration.RoutePath`). The route has no authentication of its
own: it needs the drill token that the drill middleware verified for that very
request. The body is JSON:

```json
{ "runId": "5d0c6f8e-2a4b-4c11-9a52-0e0b6a1f3c77", "includeStaffSteps": true }
```

`includeStaffSteps` is optional and defaults to `true`. The route answers:

| Status | Meaning |
| --- | --- |
| `200` | The report as JSON, **even when a step failed**: read `passed` |
| `400` | The body is malformed, or its run id differs from the token's |
| `401` | The token is missing, invalid or already used |
| `404` | The gate is closed |

The `DrillOptions.DeliveryTimeout` bounds each wait, and a run waits up to three
times, so give a client timeout of at least that long.

### Add the staff steps

The impersonation step needs a staff session. Implement
`IDrillStaffSessionSource` to supply it:

```csharp
public sealed class DrillStaffSessionSource(IHostEnvironment environment) : IDrillStaffSessionSource
{
    public ValueTask<(SessionIdentity Actor, ImpersonationGrant Grant, string ActorKey)> GetAsync(
        CancellationToken cancellationToken
    )
    {
        if (!environment.IsEnvironment("Staging"))
        {
            throw new InvalidOperationException("The drill staff session exists only in Staging.");
        }
        return ValueTask.FromResult(DrillStaff.Create());
    }
}

builder.Services.AddSingleton<IDrillStaffSessionSource, DrillStaffSessionSource>();
```

Rules for it:

- The account is a dedicated test staff account, never a real person.
- Your impersonation authorizer admits that account only for drill decoys, the
  entries with `Drill = true`.
- The source throws outside the drill's environment gate.
- Do not register it on a staging host that holds copies of real staff
  identities.

Without the source the impersonation step is reported as `Skipped`. A request can
also leave the staff steps out with `DrillRequest.IncludeStaffSteps = false`.

## Run the drill in a test

Call `ISecurityDrill.RunAsync` with an `HttpClient` that reaches the host's own
pipeline. With `WebApplicationFactory`, that is the factory's client:

```csharp
await using WebApplicationFactory<Program> factory = new StagingFactory();
using HttpClient client = factory.CreateClient();
ISecurityDrill drill = factory.Services.GetRequiredService<ISecurityDrill>();

DrillReport report = await drill.RunAsync(
    new DrillRequest(Guid.NewGuid()),
    client,
    cancellationToken
);

string failed = string.Join(", ", report.Steps
    .Where(step => step.Status == DrillStepStatus.Failed)
    .Select(step => step.Rule));
Assert.True(report.Passed, failed);
```

A run is repeatable: a second run in a row passes the same way, because every
signal, deduplication key and cap includes the run id, so a later run never folds
into an earlier run's alerts.

## Run the drill from the command line

`tasselli-drill` calls the drill route of a deployed test environment. It depends on
`HttpClient` only:

```bash
dotnet tool install --global Tasselli.Detection.Drill.Tool --version 0.41.0
tasselli-drill run --url https://staging.example.com --key-file ./drill.key
```

The full usage text:

```text
Usage: tasselli-drill run --url <base-url> [--key-file <path>] [options]

Runs the Tasselli security drill against a test environment and
prints the report as JSON on stdout. Exit codes:
  0 every step passed or was skipped    3 no answer (network, TLS, timeout)
  1 at least one step failed            4 host refused the token (401)
  2 usage error, nothing was sent       5 drill gate closed or no route (404)
                                        6 any other answer

Options:
  --url <base-url>      Base address of the host, https by default.
  --key-file <path>     File with the drill key (see below). When
                        absent the key is read from TASSELLI_DRILL_KEY.
  --run-id <guid>       Run id; a new one by default.
  --timeout <seconds>   Total time to wait, 1 to 3600, default 600. A run
                        lasts about three times the host's
                        DrillOptions.DeliveryTimeout plus cleanup.
  --skip-staff-steps    Skip the staff reset and impersonation steps.
  --allow-http          Allow http, for localhost, 127.0.0.1 and ::1 only.
  -h, --help            Show this text.

Key: the bytes the host configured as DrillOptions.Key (at least 32),
written as hex or base64 text, whitespace ignored (wrapped lines are
fine), with an optional "hex:" or "base64:" prefix. It is never
accepted as an argument. The drill runs only in a test
environment; never give this tool a production host.
```

- The key comes from `--key-file` or from the `TASSELLI_DRILL_KEY` environment
  variable, and the file wins when both are present. It is the bytes you
  configured as `DrillOptions.Key`, written as hex or base64 text. It is never an
  argument, because arguments appear in process listings and shell history.
- The default timeout is 600 seconds, enough for a run of three delivery
  timeouts at the default of 60 seconds each plus cleanup. Raise it when you
  raise `DeliveryTimeout`.
- On a system other than Windows, a key file that group or others can read makes
  the tool print a warning. A key file over 4096 bytes is refused with exit code
  `2`.
- `--allow-http` accepts `http` for loopback addresses only.
- `--skip-staff-steps` sends `includeStaffSteps: false`.
- The tool prints the report as JSON on standard output and a summary on
  standard error, so you can pipe the report to a file or a JSON tool.

| Exit code | Meaning |
| --- | --- |
| `0` | At least one step passed and none failed |
| `1` | At least one step failed or none passed, even when the report says `passed: true` |
| `2` | A usage error: nothing was sent |
| `3` | No answer: a network or TLS failure, or the timeout |
| `4` | The host refused the token (`401`); the message also covers a proxy that rewrites the path |
| `5` | The gate is closed or the route is missing (`404`) |
| `6` | Any other answer |

## Read the report

The route and `ISecurityDrill` return the same `DrillReport`:

```json
{
  "runId": "5d0c6f8e-2a4b-4c11-9a52-0e0b6a1f3c77",
  "passed": false,
  "steps": [
    { "rule": "decoy.login.attempt", "status": "Passed", "reason": null },
    { "rule": "honeypot.hits", "status": "Skipped", "reason": "TrustedClientAddress is false, so a drill source address has no partition and hits reach only the global aggregate" }
  ]
}
```

| Status | Meaning |
| --- | --- |
| `Passed` | The expected alert was delivered to every routed sink |
| `Failed` | It was not delivered in time, or the step failed; `reason` says why |
| `Skipped` | The step cannot run on this host; `reason` says why |

`passed` is `true` when at least one step passed and none failed. A skipped step
does not fail the run, so read the skipped ones. Typical reasons:

- A step that needs a feature you did not register (password login, email-link
  login, password reset, credentials, interactive sessions) is skipped and the
  reason names it. If decoys are not registered, every decoy step is skipped.
- The honeypot step needs `UseTasselliHoneypots`, and
  `HoneypotOptions.TrustedClientAddress`. Behind a proxy where it is `false`,
  hits reach only the global aggregate, and the step is skipped.
- The impersonation step needs an `IDrillStaffSessionSource`.
- The staff steps are skipped when the request leaves them out.

A step fails with a reason such as "no alert was created for the rule" or "a sink
refused the alert for good". When the drill decoys cannot be made, every step that
needs them fails and names the error. The honeypot step also fails on a host that serves
only HTTPS, because the drill calls the host over loopback and loopback
validates the certificate. A failed run is reported as `passed: false` with a
`200` answer. `Detection.DrillFailed` is the error code defined for it and is
reserved; this
release reports the failure in the report and throws nothing.

## How a request is authenticated

Every drill request carries a header
`Authorization: Drill <runId>.<nonce>.<timestamp>.<mac>`. The mac is an
HMAC-SHA256 under `DrillOptions.Key` over the method, the path and query, the
SHA-256 of the body, the run id, the nonce and the timestamp. A request is valid
for 5 minutes. Each node remembers each `(runId, nonce)` pair for 11 minutes (5 minutes of window on each side, plus one) and
refuses a second use, so a run sends many requests and none can be replayed or
redirected to another path.

Two limits follow. The replay memory is per node, so a token replayed against
another node of the same fleet is not refused by that node's memory. The token is
not bound to a host: it works on any host that shares the key, within 5 minutes.
Give each environment its own drill key.

## Source addresses

Under `WebApplicationFactory` the remote address is empty and the network
partition is `anonymous`. Inside the gate, and only for requests that carry a
valid drill token, a startup filter sets the remote address to an address of
`198.51.100.0/24` (TEST-NET-2, never routed), so the honeypot and network-limit
steps have a real, isolated partition. Because that filter touches only requests
with a valid token, a real client is never affected.

## What a run leaves behind

Every drill signal and alert carries `Drill = true` and the run id. Webhook
payloads say `"drill": true`, and mail subjects start with `[DRILL]`, so nobody
mistakes a drill alert for an incident.

After a run, Tasselli deletes the drill's signals, deduplication markers and
deliveries by run id. A janitor deletes those left by a crashed run once they are
more than an hour old.

Tasselli creates one drill decoy account and two planted credentials (a bearer
token and an exchange secret) on the first run, in the placement `drill`, and
reuses them, so the residue does not grow with every run. Know what that means:

- The placement `drill` reaches your product ports (`IDecoyAccountWriter`,
  `IDecoyPersonaSource`). Treat it as a throwaway placement that is not a real
  tenant.
- `DecoyEntry.PlantedSecret` of the drill account holds the account's password,
  so the registry and an escrow export hold it too. It is random and never
  crackable.
- A run leaves these rows in the database of a test environment, and no API can
  delete them: the drill account's `authentication_audit` rows (`PasswordSet`
  and, for each run, `PasswordRejected`, `PasswordResetIssued`, `Verified`,
  `SessionCreated` and `SessionRevoked`) and a revoked session row, its access
  context rows, which expire with their retention, and its access-chain entries,
  which are never deleted; the account and its password rows; and `action_limits`
  rows for the drill login and the TEST-NET-2 partition, which the limiter purge
  removes when their windows pass.

No mail is sent for a decoy, so the mail outbox holds nothing of a drill. Do not
point a drill at a database whose audit trail you must keep free of test rows.

### Disable the drill

**Retire the drill decoys before you turn the drill off.** The decoy sweep
recovers decoy failures from `authentication_audit`. Once the gate is closed, a
node no longer treats the placement `drill` rows as drill rows, so it would
recover the drill's past audit rows as ordinary alerts on the placement `drill`.
Retire the entries with `IDecoyProvisioner.RetireAsync` while the gate is still
open, then disable the drill.

## Errors

| Code | Cause |
| --- | --- |
| `Detection.DrillRefused` | The drill is disabled or the environment is not allowed; `MapTasselliSecurityDrill` and a drill call outside the gate |
| `Detection.DrillFailed` | Reserved; this release reports a failed run in the report |

Next: [return to intrusion detection](/tasselli-dotnet/0.41.0/en/intrusion-detection) for the keys, the
sinks and the operations that the drill proves.
