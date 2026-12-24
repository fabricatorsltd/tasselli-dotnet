# Measured performance

This page shows what sign-in and session requests cost on one machine, and how
0.38.0 compares with 0.37.0. Use it for a first size, then measure your own host:
your account lookup, your roles and your database are not in these numbers.

## What was measured

| Part | Value |
| --- | --- |
| Host and database | One Mac mini with an Apple M4, 10 cores and 24 GB |
| Database | PostgreSQL 15 in a container on the same machine, with 6 cores |
| Runtime | .NET 10.0.15, server GC |
| Load | A second machine on a wired network, with a constant number of requests per second |
| Versions | 0.37.0 from nuget.org, and the code of 0.38.0 before its release, commit `7a67fca3` |
| Date | 21 and 22 December 2026 |

The release has later changes that were not measured: a sign-in with a password
alone sends three commands fewer and briefly uses a second pooled connection on
PostgreSQL, and the .NET packages are 10.0.16.

- Latency counts from the moment a request was due, so waiting in a queue is part
  of it.
- Each run lasts 60 seconds. Two applications were measured: one with
  sign-in and sessions only, and one that adds password reset, email links and
  alerts. Where they differ, a table shows the range.
- Up to 100 requests per second for sign-in and 3,000 for the session, each
  application has 5 runs and the values are medians. Some ranges include one more
  run. At other rates it has one, except 80 sign-ins per second, with 5 runs on
  the first application.
- The sign-in limits were raised, because the shipped ones stop a load test on
  purpose. The host was behind a simulated proxy, without TLS.
- The load machine keeps at most 1,024 requests open and gives up on a request
  after 10 seconds.

## Password sign-in

A correct password: one Argon2id verification and a new session. "Completed" is
how many the host finished per second. The latency is the median, shown only
while the host keeps up: past that point it depends on how long the test lasts.

| Sign-ins per second | 0.37.0 completed | 0.37.0 latency | 0.38.0 completed | 0.38.0 latency |
| --- | --- | --- | --- | --- |
| 10 | 10 | 58 to 59 ms | 10 | 64 ms |
| 50 | 50 | 71 ms | 50 | 25 ms |
| 80 | 80 | 272 ms | 80 | 25 ms |
| 100 | 45 to 60 | over capacity | 100 | 31 ms |
| 150 | 15 | over capacity | 150 | 50 ms |
| 200 | 18 to 22 | over capacity | 192 to 196 | over capacity |
| 400 | 21 | over capacity | 174 to 175 | over capacity |

On this machine 0.38.0 keeps up with 150 sign-ins per second and reaches its
limit at about 200: there it fell behind in runs of 60 seconds, and kept up in
three runs of 30 seconds, with a median of 61 to 71 ms. 0.37.0 stopped between
80 and 90, and past that point it finished fewer sign-ins than before, because
many requests ran out of time: 30% to 47% at 100 per second, and over 75% from
150.

A wrong password and an unknown account cost the same as each other, by design:

| Attempts per second | 0.37.0 completed | 0.37.0 latency | 0.38.0 completed | 0.38.0 latency |
| --- | --- | --- | --- | --- |
| 50 | 50 | 45 ms | 50 | 17 to 18 ms |
| 100 | 97 to 99 | 0.4 to 1.4 s | 100 | 18 to 19 ms |
| 150 | 42 to 48 | over capacity | 150 | 21 to 22 ms |
| 250 | 23 to 26 | over capacity | 250 | 33 to 36 ms |

For half an hour at 50 sign-ins per second, 0.38.0 answered all 90,000 requests
with a median of 24 ms and 34 ms at the 99th percentile. With 0.37.0 they were 62
and 98 ms.

### Slower at a low rate

At 10 sign-ins per second 0.38.0 is 5 to 6 ms slower, although it uses half of
the processor time: 41 ms for each sign-in against 81. The likely cause is the
clock of the processor, which stays low when there is little to do. 0.37.0 kept
it busier, partly with garbage collection.

A test with one other busy process on the same machine supports this. Two runs
of 30 seconds each, median latency:

| At 10 sign-ins per second | 0.37.0 | 0.38.0 |
| --- | --- | --- |
| Quiet machine | 60 ms | 66 ms |
| One busy process | 63 to 64 ms | 61 ms |

We did not read the clock itself. Do not judge a version by its lowest rate
alone.

## Session requests

| Request | Rate | 0.37.0 | 0.38.0 |
| --- | --- | --- | --- |
| `GET /auth/session/me` | 1,000/s | 1.2 to 1.3 ms | 1.2 ms |
| `GET /auth/session/me` | 3,000/s | 2.2 ms | 0.9 ms |
| `GET /auth/session/me` | 6,000/s | over capacity | 2.0 to 2.1 ms |
| `GET /auth/identity/state` | 1,000/s | 1.6 ms | 1.2 ms |
| `GET /auth/identity/state` | 3,000/s | 4.1 ms | 2.0 to 2.1 ms |
| `GET /auth/identity/state` | 4,000/s | 12 to 15 ms | 3.0 ms |

## Cost of one request

Processor time of the host, managed memory allocated and database commands,
without the commands that open and close transactions, on the first application:

| Request | Processor | Allocated | Commands |
| --- | --- | --- | --- |
| Sign-in at 50/s | 70 to 21 ms | 104 to 1.3 MB | 47 to 28 |
| Wrong password at 50/s | 57 to 15 ms | 103 to 0.5 MB | 24 to 13 |
| `me` at 3,000/s | 1.1 to 0.5 ms | 186 to 81 KB | 2 to 1 |
| `state` at 3,000/s | 1.2 to 1.0 ms | 253 to 144 KB | 3 to 2 |

Each cell goes from 0.37.0 to 0.38.0. The allocated memory of a sign-in falls
because libsodium computes Argon2id in native memory. That memory is not in the
column: plan it as in
[container memory](/tasselli-dotnet/0.39.2/en/production#container-memory).

After about a minute at 50 sign-ins per second from a fresh start, the whole process
used 386 MB with 0.38.0 and 593 MB with 0.37.0, in one run each. The garbage
collector sizes the heap from the machine, so expect other values in a
container.

## Password reset and email links

A request for a password reset or a sign-in link always takes at least 400 ms, so
that its time does not tell whether the account exists. Up to 400 requests per
second both versions answer in 401 ms. At 800 per second, 0.38.0 still does, and
0.37.0 takes over 4 seconds.

## Repeat the measurement

The applications, the load generator and the scripts are in
[`benchmarks/`](https://github.com/fabricatorsltd/tasselli-dotnet/tree/main/benchmarks).
They need two machines and PostgreSQL. By default they use the packages of 0.37.0
from nuget.org; the page there explains how to measure another version.

## How to read these numbers

- The database ran on the same machine, inside a virtual machine. Your ceiling
  depends on your database as much as on your host.
- A sign-in is work for the processor. Count 40 ms of one core of the host for
  each, plus the work of the database, and keep half of the capacity free for a
  peak.
- The [limits](/tasselli-dotnet/0.39.2/en/passwords#limits-and-the-client-ip) stop one network after 300
  attempts in 15 minutes. Many networks together can still reach the ceilings
  above.
