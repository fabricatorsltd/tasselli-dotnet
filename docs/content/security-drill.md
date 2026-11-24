# Prove your alerts with a security drill

Use the security drill to check, in a test environment, that every detection
rule you rely on reaches your sinks. The drill fires each drillable rule through
your real HTTP pipeline, waits until each alert is delivered to every routed
sink, and returns a report. Run it in CI and before a release: an alert path
that was never exercised is an assumption. Available since **0.28.0**.

The drill needs [intrusion detection](doc:intrusion-detection) registered with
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
- `honeypot.hits`, through requests to a honeypot path;
- `fab.alerts.suppressed`, by exceeding the drill's own small per-run cap with a
  drill-only rule.

Then it waits, up to `DrillOptions.DeliveryTimeout`, until each expected alert is
`Delivered` for every sink the router chose.

Some rules cannot be drilled and are covered by Foundation's tests only:
`decoy.second-factor.attempt` (no continuation exists for a decoy),
`decoy.email-link.redeemed` and `decoy.reset.redeemed` (no link is ever issued to
a decoy), `decoy.oidc.*` (it needs a provider) and `decoy.passkey.resolved` (it
needs a private key).

<!-- TODO(integration): confirm the list and the order of steps against the final SecurityDrill (WP-11). -->

## Know the gate

The drill runs only when `DrillOptions.Enabled` is `true` **and** the host
environment name is `Development` or is listed in
`DrillOptions.AllowedEnvironments`.

- `Production` in `AllowedEnvironments` fails validation.
- An environment that is neither `Development` nor listed refuses with
  `Detection.DrillRefused`.
- `MapFoundationSecurityDrill` throws at map time outside the gate, so a
  production host that registers the route fails at start instead of exposing
  it.
- Inside the gate, the drill's decoy is crackable by construction and its
  password is held in the drill's registry entry. This is a test-only exemption
  from the `AllNodesConfirmed` gate. It is valid only inside the drill's
  environment gate.

The gate is your configuration. A production host that is misconfigured as
`Development` and given the drill key would run the drill. Do not give a
production host a drill key.

## Register the drill

Create a drill key: at least 32 random bytes, kept in your secret store, separate
from the detection and decoy keys.

```csharp
builder.Services.AddFoundationSecurityDrill(options =>
{
    options.Enabled = true;
    options.Key = [.. Convert.FromBase64String(builder.Configuration["Drill:Key"]!)];
    options.AllowedEnvironments = ["Staging"];
});

app.MapFoundationSecurityDrill();
```

| Option | Default | Meaning |
| --- | --- | --- |
| `Enabled` | `false` | Turns the drill on, inside the gate |
| `Key` | none | The drill token key, at least 32 bytes |
| `AllowedEnvironments` | none | Environment names besides `Development`; never `Production` |
| `DeliveryTimeout` | 60 seconds | How long a run waits for every expected alert |

`AddFoundationSecurityDrill` registers `ISecurityDrill` and a startup filter, both
inside the gate only. `MapFoundationSecurityDrill` maps the route that the
`fab-drill` tool calls.

<!-- TODO(integration): state the route path and its method once WP-11 fixes them. -->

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

`fab-drill` calls the drill route of a deployed test environment. It depends on
`HttpClient` only:

```bash
dotnet tool install --global Fabricators.Detection.Drill.Tool --version 0.28.0
fab-drill run --url https://staging.example.com --key-file ./drill.key
```

| Argument | Meaning |
| --- | --- |
| `--url` | The base URL of the test environment |
| `--key-file` | A file that holds the drill key (base64) |
| `--run-id` | A run id; a fresh GUID by default |
| `--timeout` | Seconds to wait for the report |

The key comes from `--key-file` or from the `FAB_DRILL_KEY` environment variable,
and never from a command-line argument, because arguments appear in process
listings and shell history. The tool prints the report as JSON and exits with
`0` when every step passed, `1` when a step failed and `2` on a usage error.

<!-- TODO(integration): confirm the exact flags, the key file format and the exit codes against WP-12. -->

## Read the report

The route and `ISecurityDrill` return the same `DrillReport`:

```json
{
  "runId": "5d0c6f8e-2a4b-4c11-9a52-0e0b6a1f3c77",
  "passed": false,
  "steps": [
    { "rule": "decoy.login.attempt", "status": "Passed", "reason": null },
    { "rule": "honeypot.hits", "status": "Skipped", "reason": "HoneypotOptions.TrustedClientAddress is false" }
  ]
}
```

| Status | Meaning |
| --- | --- |
| `Passed` | The expected alert was delivered to every routed sink |
| `Failed` | It was not delivered in time; `reason` says why |
| `Skipped` | The step cannot run on this host; `reason` says why |

`passed` is `true` when no step failed. A skipped step does not fail the run, so
read the skipped ones:

- The honeypot step needs `HoneypotOptions.TrustedClientAddress`. Behind a proxy
  where it is `false`, hits reach only the global aggregate, and the drill reports
  the step as skipped instead of passing or failing.
- The impersonation step needs an `IDrillStaffSessionSource`.

`Detection.DrillFailed` is the error code for a run that did not see every
expected alert delivered.

<!-- TODO(integration): confirm where Detection.DrillFailed surfaces (report only, or an exception) against WP-11. -->

## How a request is authenticated

Every drill request carries a header
`Authorization: Drill <runId>.<nonce>.<timestamp>.<mac>`. The mac is an
HMAC-SHA256 under `DrillOptions.Key` over the method, the path and query, the
SHA-256 of the body, the run id, the nonce and the timestamp. A request is valid
for 5 minutes. The host remembers each `(runId, nonce)` pair for 10 minutes and
refuses a second use, so a run sends many requests and none can be replayed or
redirected to another path.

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

After a run, Foundation deletes the drill's signals, deduplication markers and
deliveries by run id. A janitor deletes those left by a crashed run once they are
more than an hour old.

Foundation creates one drill decoy account and one drill credential per
environment on the first run, in the placement `drill`, and reuses them, so the
residue does not grow with every run. A run leaves these rows in the database of
a test environment, and no API can delete them:

- the drill account's `authentication_audit` rows (`PasswordSet` and one
  `PasswordRejected` row per run), its access context rows, which expire with
  their retention, and its access-chain entries, which are never deleted;
- the drill account and its password rows;
- `action_limits` rows for the drill login and the TEST-NET-2 partition, which the
  limiter purge removes when their windows pass.

No mail is sent for a decoy, so the mail outbox holds nothing of a drill. Do not
point a drill at a database whose audit trail you must keep free of test rows.

<!-- TODO(integration): confirm the residue list and the janitor age against WP-11. -->

## Errors

| Code | Cause |
| --- | --- |
| `Detection.DrillRefused` | The drill is disabled or the environment is not allowed |
| `Detection.DrillFailed` | A run did not see every expected alert delivered |

Next: [return to intrusion detection](doc:intrusion-detection) for the keys, the
sinks and the operations that the drill proves.
