# Call customer URLs with the guarded client

When a tenant or a customer chooses the URL your product calls (a webhook
endpoint, an integration callback, a feed to import), an ordinary `HttpClient`
lets them aim your server at its own network: a cloud metadata endpoint, an
admin port on loopback, a database on a private address. This is server-side
request forgery (SSRF).

`GuardedHttpClientFactory` in `Tasselli.Kernel` (namespace
`Tasselli.Kernel.Net`) creates a client that refuses every address that is not
public, checks the addresses it actually connects to, never follows a redirect
and never uses a proxy. It has no registration; a host that does not call it
sees no change.

## Any public destination

```csharp
HttpClient client = GuardedHttpClientFactory.Create(new GuardedHttpOptions
{
    Destinations = GuardedDestinations.AnyPublic,
});
```

Create one client per set of options and keep it for the life of the host, as
you would any `HttpClient`. Send with the asynchronous methods; a synchronous
`Send` throws `NotSupportedException`, because it would skip the checks.

## Only registered endpoints

A sandbox environment that may reach only the endpoints its tenant registered
answers each request in `AllowAsync`:

```csharp
HttpClient client = GuardedHttpClientFactory.Create(new GuardedHttpOptions
{
    Destinations = GuardedDestinations.AllowList,
    AllowAsync = (request, ct) => registry.IsRegisteredAsync(
        request.Options.TryGetValue(SandboxKey, out string? sandbox) ? sandbox : null,
        request.RequestUri!, ct),
});
```

The callback runs for every request, before any name is resolved. `false` or an
exception refuses the request. The address rule still applies to the endpoints
it admits. `AllowList` without `AllowAsync`, or `AllowAsync` in `AnyPublic`
mode, fails `Create`.

## What a request goes through

1. **Before the network.** The URL is absolute, at most 2048 characters, without
   user info or fragment, `https` (unless `RequireHttps` is off) and on an
   allowed port. The host is at most 253 characters, not a single label
   (`intranet`) unless `AllowSingleLabelNames` is on, and does not end in
   `.localhost`, `.local`, `.internal` or `.home.arpa`. The request sets no
   `Host` header, asks HTTP/2 at most and never `RequestVersionOrHigher`. An IP
   literal host must pass the address rule and your denials. In `AllowList`
   mode, `AllowAsync` answers.
2. **Connect.** The name is resolved once. When **any** answer fails the
   address rule or your denials, the request is refused, so a name that mixes a public and a
   private address cannot be used. At most `MaximumCandidates` addresses of the
   chosen families are tried in order, each with its own
   `ConnectTimeoutPerCandidate`, and the socket connects to the address that
   was checked. A second resolution cannot swap it, which is the defense
   against DNS rebinding. TLS still validates the certificate against the host
   name.
3. **Response.** A `3xx` is returned to you as it is and never followed. At most
   `MaximumResponseBytes` of the body are read. With `Truncate` the rest is
   dropped and the connection closed; with `Fail` a longer body is refused.
   A truncated body is the raw bytes with the original content headers,
   `Content-Encoding` included, so a compressed or multi-byte body cut short
   may not decode.

The client never uses a proxy, whatever `HTTPS_PROXY` or
`HttpClient.DefaultProxy` say: the address check runs in the connect callback,
which a proxy would bypass. Hosts behind a mandatory egress proxy cannot use it.

The client downloads no certificates either. A server must send its intermediate
certificates: the URL of a missing one is chosen by the server's certificate, and
that download would not pass the address rule. A server that leaves them out is
refused, even where a browser accepts it.

## Options

| Option | Default | Range |
| --- | --- | --- |
| `Destinations` | `AnyPublic` | `AnyPublic`, `AllowList` |
| `AllowAsync` | none | Required in `AllowList`, refused in `AnyPublic` |
| `RequireHttps` | `true` | `false` also accepts `http` |
| `AllowedPorts` | 443, 8443 | Ports 1 to 65535; empty accepts every port |
| `AddressFamilies` | `Any` | `Any`, `IPv4Only`, `IPv6Only` |
| `PrivateNetwork` | `Refuse` | `Refuse`, `AllowPrivate` |
| `AllowSingleLabelNames` | `false` | `true` only with `AllowPrivate` |
| `DeniedNetworks` | empty | Networks refused on top of the rule; no IPv4-mapped prefix, no `0.0.0.0/0` |
| `DenyAddress` | none | `true` or an exception refuses the address |
| `ExclusiveTrustedRoots` | empty, the system roots | Self-issued CA certificates without a private key, one of them valid now |
| `MaximumCandidates` | 4 | 1 to 16 |
| `ConnectTimeoutPerCandidate` | 3 seconds | 100 milliseconds to 30 seconds |
| `Timeout` | 15 seconds | 1 to 120 seconds, for the whole request |
| `MaximumResponseBytes` | 64 KiB | 0 to 16 MiB |
| `ResponseOverflow` | `Truncate` | `Truncate`, `Fail` |
| `MaximumResponseHeadersKilobytes` | 32 | 1 to 256 |
| `PooledConnectionLifetime` | 2 minutes | Zero to 1 hour |
| `PooledConnectionIdleTimeout` | 30 seconds | Zero to 1 hour |
| `MaxConnectionsPerServer` | 4 | 1 to 256 |
| `SuppressActivityHeaders` | `false` | `true` sends no [trace headers](/tasselli-dotnet/0.40.0/en/guarded-http#send-no-trace-headers) |

`Create` copies and checks the options and throws `ArgumentException` for a
value out of range. Changing the options object afterwards does not change the
client.

Keep the ports at 443 and 8443 unless a customer really needs another one: an
open port list lets a tenant use your server to probe arbitrary ports of third
parties.

## Refusals

Every refusal throws `GuardedDestinationException`, an `HttpRequestException`,
with one fixed message. `Reason` tells your code what happened:

| `Reason` | When |
| --- | --- |
| `Url` | The URL, the `Host` header, the HTTP version or an IP literal host was refused before the network |
| `NotAllowed` | `AllowAsync` answered `false` or threw |
| `NonPublicAddress` | The name resolved to at least one address the rule, `DeniedNetworks` or `DenyAddress` refuses |
| `NoAddress` | The name did not resolve, or no address of the chosen families was left |
| `Unreachable` | No candidate accepted a connection in time |
| `Overflow` | The body was longer than the limit with `ResponseOverflow = Fail` |

Use `Reason` for your logs and detection signals only. Never show it to a
tenant, in an error message, a delivery log or a status page: telling
`NonPublicAddress` from `NoAddress` tells the tenant which internal names
exist, and the client becomes a map of your network. Show the tenant that the
call failed, nothing more.

## Private networks

`PrivateNetwork = AllowPrivate` makes 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12,
192.168.0.0/16 and fc00::/7 reachable, for hosts that call services on an
isolated network. 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, ::/128, ::1/128,
fe80::/10 and every other block of the table stay refused. Prefer `AllowList`
with the exact endpoints, so a tenant cannot reach every private service.
Some clouds offer their own services inside the ranges `AllowPrivate` opens. The
client always refuses fd00:ec2::/32 (AWS), fd20:ce::254 (Google Cloud) and
fd00:c1::a9fe:a9fe (Oracle Cloud), and the public address 168.63.129.16 (Azure).
Another one, such as `100.100.100.200` in 100.64.0.0/10, needs an entry in
`DeniedNetworks`: `100.100.100.200/32`.

A host name needs a dot even then. `AllowSingleLabelNames = true` also accepts
a single label such as `receiver`, a container or staging service name, and
`Create` refuses it without `AllowPrivate`. `localhost`, `local` and
`internal` stay refused. The resolver may complete a single label with the
machine's search domains, and on some systems ask the local network by
multicast name resolution, which any machine on the segment can answer, so the
name can land on another address than you expect. Every answer still passes
the address rule and your denials at connect, so a single label reaches no
address that `AllowPrivate` does not already open, and never loopback or
link-local, where 169.254.169.254 lives. A metadata address inside a range
`AllowPrivate` opens stays reachable unless `DeniedNetworks` refuses it. A trailing dot (`receiver.`) skips the
search domains.

## Deny more addresses

Some services trust your own public egress address as an origin, so a tenant
who aims the client at that address borrows the trust. `DeniedNetworks` refuses
further networks in CIDR form; `DenyAddress` answers for each address, for a
list that changes while the host runs:

```csharp
using System.Net;

var options = new GuardedHttpOptions
{
    // The address your own traffic leaves from, which some services trust.
    DeniedNetworks = [new IPNetwork(egressAddress, 32)],
};
using HttpClient client = GuardedHttpClientFactory.Create(options);
```

Both run where the address rule runs: on an IP literal host before the network
and on every resolved address at connect, so a second resolution cannot get
past them. A denied address is refused as a non-public one: `Url` for a
literal, `NonPublicAddress` for a name with any denied answer. An IPv4-mapped
IPv6 address is read as IPv4, so `DenyAddress` never sees the mapped form;
`Create` refuses an IPv4-mapped prefix in `DeniedNetworks`, since it would
never match. It also refuses a default entry, likely a value that failed to
bind, and `0.0.0.0/0`, which .NET treats as equal to it; to refuse every IPv4
address, set `AddressFamilies` to `IPv6Only` or answer from `DenyAddress`.
`DenyAddress` answering `true` or throwing refuses the address.
Denials only narrow the rule: they never admit an address it refuses, whatever
`PrivateNetwork` says. Keep `DenyAddress` quick and free of I/O, because it
runs on the connect path. Since it runs at connect, a newly denied address
still serves the pooled connections already open to it, until
`PooledConnectionLifetime` (2 minutes by default) or
`PooledConnectionIdleTimeout` (30 seconds by default) closes them.

The OpenID Connect client does not take `DeniedNetworks` or `DenyAddress`. Its
`ExternalHttpClientPolicy` reaches only the origins and pinned endpoints the
host lists, so no tenant picks its destination; a host that must also keep
identity provider traffic off one of its addresses relies on the origins it
trusts, not on these options.

## Trust a private certificate authority

A receiver on a staging or isolated network may have a certificate of a private
certificate authority (CA). `ExclusiveTrustedRoots` names the roots this client
trusts, without a change to the machine or to other clients:

```csharp
using System.Security.Cryptography.X509Certificates;

using X509Certificate2 root = X509CertificateLoader.LoadCertificateFromFile("staging-ca.crt");
HttpClient client = GuardedHttpClientFactory.Create(new GuardedHttpOptions
{
    ExclusiveTrustedRoots = [root],
});
```

The roots **replace** the system roots, they are not added to them: this client
refuses a certificate of a public CA. Use a second client, without the option,
for public destinations. When the list is empty, the client trusts the system
roots as before.

- **What is still checked.** The host name, the dates, the server
  authentication usage and the chain up to one of your roots. The address rule
  and your denials apply as before: a trusted certificate opens no address, so a
  receiver on a private address also needs `AllowPrivate`.
- **Intermediates.** The server must send them, as with the system roots. Do not
  list an intermediate as a root: `Create` refuses it.
- **Revocation.** It is not checked, the same as with the system roots. To stop
  trusting a private CA, remove its root and create a new client.
- **What `Create` refuses.** A certificate with its private key, one that is not
  a self-issued CA certificate, and a list with no certificate that is valid
  now. During a rotation, list the old and the new root together: one that has
  expired, or is not valid yet, trusts nothing and does not stop the host.
- **Lifetime.** `Create` copies the certificates, so you can dispose yours. A
  new list needs a new client. Dispose the old one, since its open connections
  were accepted with the old roots.

A certificate that fails the check throws an `HttpRequestException` with an
`AuthenticationException` inside, as for any `HttpClient`, and not a
`GuardedDestinationException`. Do not show its message to a tenant.

The option belongs to this client only. Outbound webhooks and the OpenID
Connect client do not take it.

## Send no trace headers

By default .NET adds the trace context of the current activity, such as
`traceparent`, and its baggage to every request. A third party can then link your
requests to each other and read the baggage. `SuppressActivityHeaders` leaves these
headers out:

```csharp
using HttpClient probe = GuardedHttpClientFactory.Create(
    new GuardedHttpOptions { SuppressActivityHeaders = true });
```

A header that your code sets on a request is still sent. .NET makes the client span
in the same step as the headers, so with the option there is no client span either;
the HTTP metrics stay. Start an activity around the call when you want a span.
[Outbound webhooks](/tasselli-dotnet/0.40.0/en/outbound-webhooks) are always sent this way.

## Test your code against a local receiver

The client refuses loopback, so a test cannot point it at a receiver on its own
machine. `GuardedHttpTestClient` creates the same client for tests: the test
lists the names that resolve, and every connection goes to one port of
127.0.0.1.

```csharp
using System.Net;

using HttpClient client = GuardedHttpTestClient.Create(
    new GuardedHttpOptions { ExclusiveTrustedRoots = [testRoot] },
    receiverPort,
    new Dictionary<string, IPAddress[]>
    {
        ["receiver.example.com"] = [IPAddress.Parse("93.184.216.34")],
        ["inside.example.com"] = [IPAddress.Parse("10.0.0.1")],
    });

await client.GetAsync("https://receiver.example.com/hook"); // reaches the receiver
await client.GetAsync("https://inside.example.com/hook");   // NonPublicAddress
```

Every rule stays on. The addresses you list pass the address rule and the
denials as DNS answers do, and nothing is sent to them. The URL keeps its real
port, such as 443, whatever port the receiver has. A name that is not listed
fails with `NoAddress`, and a loopback URL is still refused. TLS is real: give
the receiver a certificate of a test CA and list its root, or set
`RequireHttps` to `false` in the test.

It is not a way around the guard. This client reaches one port of its own
machine and nothing else, and only code can create it: no option, registration
or configuration value turns a client of `GuardedHttpClientFactory` into one.
Let your code take the `HttpClient`, and create this one only in the test
project.

## Address rule

`GuardedHttpClientFactory.IsPublicAddress` applies the rule on its own. An
IPv4-mapped IPv6 address is read as IPv4. The rule refuses every block of the
IANA special-purpose registries, multicast and the reserved range, including
the blocks IANA marks globally reachable (the AS112, AMT and anycast
assignments, ORCHIDv2, 64:ff9b::/96): no ordinary HTTPS endpoint lives there.

IPv4, as of the IANA IPv4 Special-Purpose Address Registry update of
2026-12-08:

| Block | Purpose | `AllowPrivate` |
| --- | --- | --- |
| 0.0.0.0/8 | This network | Refused |
| 10.0.0.0/8 | Private use | Reachable |
| 100.64.0.0/10 | Shared address space | Reachable |
| 127.0.0.0/8 | Loopback | Refused |
| 169.254.0.0/16 | Link local, cloud metadata | Refused |
| 172.16.0.0/12 | Private use | Reachable |
| 192.0.0.0/24 | IETF protocol assignments | Refused |
| 192.0.2.0/24 | Documentation (TEST-NET-1) | Refused |
| 192.31.196.0/24 | AS112-v4 | Refused |
| 192.52.193.0/24 | AMT | Refused |
| 192.88.99.0/24 | Deprecated 6to4 relay anycast | Refused |
| 192.168.0.0/16 | Private use | Reachable |
| 192.175.48.0/24 | Direct delegation AS112 service | Refused |
| 198.18.0.0/15 | Benchmarking | Refused |
| 198.51.100.0/24 | Documentation (TEST-NET-2) | Refused |
| 203.0.113.0/24 | Documentation (TEST-NET-3) | Refused |
| 224.0.0.0/4 | Multicast | Refused |
| 240.0.0.0/4 | Reserved | Refused |
| 255.255.255.255/32 | Limited broadcast | Refused |

IPv6, as of the IANA IPv6 Special-Purpose Address Registry update of
2025-10-09. Every address outside 2000::/3 is refused, which covers the
registry blocks below it; inside 2000::/3 the listed blocks are refused.

| Block | Purpose | `AllowPrivate` |
| --- | --- | --- |
| Outside 2000::/3 | Not global unicast | Refused, except fc00::/7 |
| ::/128 | Unspecified | Refused |
| ::1/128 | Loopback | Refused |
| 64:ff9b::/96 | IPv4/IPv6 translation (NAT64) | Refused |
| 64:ff9b:1::/48 | Local IPv4/IPv6 translation | Refused |
| 100::/64 | Discard only | Refused |
| 100:0:0:1::/64 | Dummy prefix | Refused |
| 5f00::/16 | Segment routing (SRv6) SIDs | Refused |
| fc00::/7 | Unique local | Reachable |
| fe80::/10 | Link local | Refused |
| ff00::/8 | Multicast | Refused |
| 2001::/23 | IETF protocol assignments: Teredo, anycast, benchmarking, AMT, AS112, ORCHID, drone entity tags | Refused |
| 2001:db8::/32 | Documentation | Refused |
| 2002::/16 | 6to4 | Refused |
| 2620:4f:8000::/48 | Direct delegation AS112 service | Refused |
| 3fff::/20 | Documentation | Refused |

NAT64 (64:ff9b::/96) is refused, so an IPv6-only host that reaches IPv4 through
NAT64 cannot use the client yet.

## Deployment

- Run these calls from a dedicated egress address, so the receivers' allow
  lists and your own firewall can tell them from the rest of your traffic.
- A network egress filter that refuses private destinations is a useful second
  layer; the client does not need it.
- Log `Reason`, the tenant and the host name, never the full URL when it may
  carry a token.
