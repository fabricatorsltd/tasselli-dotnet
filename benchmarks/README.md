# Tasselli benchmarks

Sizing data for hosts that run Tasselli: idle footprint, startup, the cost of
one request (CPU, allocations, database round trips) and behavior under load.
The focus is Argon2id password login and the padded routes, whose latency is
deliberate.

The apps reference the published Tasselli 0.37.0 packages from nuget.org, not
the source in this repository. To measure another build, pack it into a folder
and publish with `-p:TasselliVersion=<version> -p:TasselliFeed=<folder>`. The
folder has its own `Directory.Build.props`, `Directory.Packages.props` and
`global.json`, is not part of `Tasselli.slnx`, and is not built by
`scripts/verify.sh` or CI.

## Layout

| Path | What it is |
| --- | --- |
| `Baseline/` | The empty endpoint without Tasselli: the network, Kestrel and generator floor |
| `Minimal/` | Password identity and sessions only |
| `Full/` | Minimal plus password reset, email-link login, security alerts (a sink that drops alerts) and honeypot routes |
| `Common/` | Shared host code: ports, trusted proxy, metrics, the product ports, seeding and reset |
| `LoadGen/` | Open-loop HTTP load generator (console app) |
| `scripts/` | Shell scripts that drive the runs over ssh |
| `results/` | Fetched results, not committed |

## Topology

- App host: the apps and PostgreSQL (database `tasselli_bench`) on one machine.
  The apps listen on port 5080 for load and on 127.0.0.1:5081 for the
  metrics snapshot and the run reset (the admin routes answer only on that
  listener). In the reference setup the app host is a macOS machine and
  PostgreSQL runs in a container under Docker Desktop, so every database
  round trip also crosses the Docker port forwarder and VM; a native or Linux
  database answers faster. The database's CPU is not part of the app's CPU
  numbers: `mini.sh sample` records the container's CPU and memory next to
  the app samples when `~/tasselli-bench/pg-container` names the container.
- Load generator: a separate Linux machine, pinned to a CPU set with
  `taskset`.
- Controller: any machine with ssh access to both. It runs no build and no
  load; the scripts only call ssh and rsync.

Each app runs from `dotnet publish -c Release` output, started with the shared
`dotnet` host (`dotnet bench-minimal.dll`), with server GC (the ASP.NET Core
default).

### TLS and client addresses

The session and login routes refuse plain HTTP. The apps run as they would
behind a TLS-terminating proxy: plain HTTP on 5080, with `X-Forwarded-Proto`
and `X-Forwarded-For` trusted only from the networks in
`BENCH_TRUSTED_PROXIES` (the generator's address). The generator sends
`X-Forwarded-Proto: https` and, with `--xff N`, spreads requests over N client
addresses in 198.18.0.0/15, the benchmarking range, so the per-network limiter
keys see many clients. TLS handshake and encryption costs are not measured.

## The generator

`LoadGen` schedules requests at a constant arrival rate on a dedicated thread
(sleep, then spin for the last 2 ms) and measures latency from the scheduled
send time, so a slow answer or a busy generator becomes latency instead of a
lower rate (no coordinated omission). It keeps every sample and reports exact
percentiles (nearest rank), the offered rate and the completed rate (answers
over the time to the last answer), the send lag (actual minus scheduled send), the connection reuse
ratio, the generator's own CPU and GC pause time, and the busy and steal
percentages of its CPU set from `/proc/stat`. It uses workstation concurrent
GC, so collections do not stop server GC heaps on every generator core; the
GC pause time is in each result.

```sh
dotnet loadgen.dll --url http://APP:5080 --scenario login --rate 100 \
    --duration 60 --warmup 10 --accounts 20000 --xff 4096 --out run.json
dotnet loadgen.dll --url http://APP:5080 --scenario empty --mode rtt --count 2000
dotnet loadgen.dll summarize results/DIR/*-r[0-9].json
```

## Scenarios

All routes use the native client profile: a binding from
`POST /auth/session/native/bench/context`, then `X-Session-Binding` and, for
signed-in requests, a bearer access token.

| Scenario | Request | Notes |
| --- | --- | --- |
| `empty` | `GET /bench/empty` | The floor; on the Tasselli apps it adds the middleware pipeline |
| `me` | `GET /auth/session/me` | Authenticated session read: token and session validation |
| `state` | `GET /auth/identity/state` | Session read plus the identity policy and facts |
| `login` | `POST /auth/identity/login/native/password` | Correct password: Argon2id (m=19456 KiB, t=2, p=1) and a new session |
| `login-wrong` | same, wrong password | Argon2id against the stored hash |
| `login-unknown` | same, unknown login | Argon2id against the dummy hash (timing equalization) |
| `reset` | `POST /auth/identity/password-reset/native/request` | Padded to 400 ms by design (Full only) |
| `email-link` | `POST /auth/identity/login/native/email-link` | Padded to 400 ms by design (Full only) |
| `honeypot` | `GET /.env` | Recorded in memory, then the normal 404 (Full only) |

The padded routes are reported apart from the others: their latency is the
padding, and what they cost is concurrency (requests held open) and CPU.

`me` and `state` sign in `--sessions` accounts before the run and sign them in
again every 10 minutes, since an access token lasts at most 15 minutes.

### Limits

Tasselli's login limits would turn a load test into 429 answers. The apps read
`BENCH_LIMITS`:

- `raised` (default for throughput runs): every password login, reset and
  email-link limit keeps its shipped windows, so the limiter reads and writes
  the same rows per request, and each window's maximum is raised to the
  ceiling, 1000. With `--xff 4096` and 20000 accounts no key fills.
- `shipped`: Tasselli's defaults. The `shipped` suite step logs in from one
  address at 2 per second for 5 minutes, so `password.network` (300 per 15
  minutes) answers 429 after 300 attempts.

Other settings: `MaximumSessions` 100 (the ceiling) and `AccessLifetime` 15
minutes. `MaximumConcurrentVerifications` keeps its default, the processor
count; when the Argon2id gate stays full for 5 seconds a login answers 429,
which is the shipped saturation behavior. Honeypots keep
`TrustedClientAddress` off, so honeypot runs do not spend the login budgets
of the generator's addresses.

Before each run `run.sh` calls `POST /bench/reset` on the admin port, which
deletes sessions, tokens, limiter counters, continuations, challenges,
one-time intents and audit rows with EF Core `ExecuteDelete`, and on Full
`POST /bench/reset-detection` deletes the detection rows; then `mini.sh`
runs `VACUUM (ANALYZE)` on the bench database. Accounts and passwords stay,
so runs are independent.

### Product side

The apps supply the smallest product ports so the numbers show Tasselli's
cost: a `bench_users` table with a unique index on the login (one indexed
read per login), principal facts with no roles and no database read, and
mailers that drop the message. A real product's resolver and facts add their
own reads.

The schema is created with `EnsureCreated` (no migrations) by `seed`, which
also creates the accounts with Argon2id passwords at the production
parameters.

## Server-side metrics

`GET 127.0.0.1:5081/bench/metrics` returns process CPU seconds, working set,
managed heap, total allocated bytes, GC counts and pause time, thread counts,
the database commands (an EF Core command interceptor: queries and
statements) and the transaction commands (commit, rollback and savepoints,
from a transaction interceptor). Their sum is the database round trips.

`mini.sh sample` writes the snapshot and the RSS every second during a run.
The RSS includes the memory that earlier scenarios left in the same process,
so do not compare or publish the `app rss` column of a suite. Measure memory
from a fresh start, one scenario for each start.
`summarize` cuts that series at the generator's measured window (the
`measuredFromUtcMs` and `measuredToUtcMs` of each result) and divides by the
answers in the window, so the generator's setup and warmup are left out, up
to the one-second sampling step at each edge. The hosts' clocks must be
synced. Before and after snapshots of each run are kept as well.

## Running

Prerequisites:

- The app host runs macOS, because `mini.sh` reads its load with the macOS
  `top` and `sysctl`. The generator runs Linux with `taskset`.
- .NET SDK 10.0.404 in `~/.dotnet` on both machines, where the scripts look for
  it.
- PostgreSQL reachable from the app host. Without `BENCH_DB` the apps use
  `127.0.0.1:55432`, user `postgres`, no password and the database
  `tasselli_bench`. For another server put this line in
  `~/.zshenv` on the app host, which zsh also reads for the commands the scripts
  send over ssh:

  ```sh
  export BENCH_DB="Host=127.0.0.1;Port=5432;Username=bench;Password=...;Database=tasselli_bench;Maximum Pool Size=90"
  ```

- A private network. The apps listen on every address on port 5080, over plain
  HTTP, with raised limits and accounts whose password is in this repository.
  Stop them afterwards with `mini.sh stop`.

**The database is wiped.** Every run deletes the sessions, tokens, limits, audit
and detection rows of the database it uses. The apps refuse a database whose name
does not start with `tasselli_bench`.

Copy `benchmarks/` to `~/tasselli-bench/src` on both machines, then:

```sh
cd ~/tasselli-bench/src

# Generator: build pinned to its CPU set.
taskset -c 0-5,12-17 dotnet publish LoadGen -c Release -o ~/tasselli-bench/loadgen

# App host: publish the apps and seed the accounts (also creates the schema).
for a in Baseline Minimal Full LoadGen; do
    l=$(echo $a | tr A-Z a-z)
    dotnet publish $a -c Release -o ~/tasselli-bench/$l
done
sh ~/tasselli-bench/src/scripts/mini.sh seed full 20000

# Controller.
scripts/calibrate.sh                      # empty endpoint, RTT and rates, 5 runs each
scripts/summarize.sh DIR                  # fetch and summarize any results directory
scripts/footprint.sh                      # startup and idle RSS, 5 starts per app
scripts/suite.sh minimal load             # low, medium, high, 5 runs each
scripts/suite.sh minimal saturation
scripts/suite.sh minimal knee             # sign-in between 60 and 90 per second
scripts/suite.sh minimal warm             # sign-in right after wrong passwords
scripts/suite.sh full load
scripts/suite.sh full saturation
scripts/suite.sh full shipped
SOAK_SCENARIO=login SOAK_RATE=50 scripts/suite.sh full soak
```

The scripts take the hosts from `MINI` and `NODE` and the app URL from
`APP_URL`, in the environment or in `benchmarks/hosts.env` (not committed),
and the generator CPU set from `CPUS`. On the app host, put the generator's
address as a CIDR (for example `192.0.2.10/32`) in
`~/tasselli-bench/trusted-proxies`. Every run first waits up to
`IDLE_WAIT` seconds for the app host's CPU to be `IDLE_MIN` percent idle and
records its load, top processes and containers.

### What Full does not include

Full adds the features that change the measured routes. It has no second
factor enrolled on the accounts, no access policy (`AddTasselliAccess`), no
decoy accounts or credentials, no audit trail export, notifications,
presence, search, webhooks, MCP or OIDC. Honeypots run with
`TrustedClientAddress` off, so they measure the untrusted path (one global
aggregate).

## Reading the results

Report each Tasselli scenario as the difference from the empty endpoint at
the same rate. Accept a scenario's numbers when five runs give a coefficient
of variation under 5 percent for p50 and p95, the generator's CPU set stays
under 50 percent busy with no steal, and the send lag p99 stays well under
the measured latency.

Latency at a low rate is not the best case. On an almost idle host the same
request costs more CPU than under load: on the reference app host one password
login used 41 ms of CPU at 10 per second and 20 ms at 50 per second, with the
same commands and allocations. The likely cause is the clock of idle cores. A
build that wastes CPU can look faster there, probably because its garbage
collections keep the cores busy: at 10 logins per second 0.37.0 had a p50 of 59 ms and the
build after it 64 ms, against 71 and 25 ms at 50 per second. Compare two builds
at the rates in between and at saturation as well, never at the lowest rate
alone.
