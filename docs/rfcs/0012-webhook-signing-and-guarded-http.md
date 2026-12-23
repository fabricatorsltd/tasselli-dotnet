# RFC 0012: Webhook signing and a guarded outbound HTTP client

- Status: Implemented
- Target version: 0.36.0
- Created: 2026-12-18
- Discussion: [#20](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/20)
- Tracking issue: [#23](https://github.com/fabricatorsltd/tasselli-dotnet/issues/23)
- Supersedes: None
- Superseded by: None

## Summary

This RFC makes two pieces of code Tasselli already has public, general and
shared:

1. **`StandardWebhookSigner`**, a Standard Webhooks signer and verifier.
   Today the signing lives in the detection webhook sink, is internal and
   cannot verify.
2. **`GuardedHttpClientFactory`**, an HTTP client for destinations chosen
   by tenants or customers. It refuses every address that is not public,
   checks the addresses it actually connects to, never follows redirects
   and never uses a proxy. Today that core lives in the OpenID Connect
   package, accepts only a fixed list of origins and misses several
   special-purpose address blocks.

Both go into `Tasselli.Kernel`, which needs nothing beyond the BCL for
them. Detection moves onto the signer; OpenID Connect moves onto the
guarded client's connect core in its own slice, part of this RFC, with
its exceptions and timings kept. A host that does not call either type sees no change.

[RFC 0013](0013-outbound-webhooks.md) (outbound webhooks) and
[RFC 0014](0014-inbound-webhook-verification.md) (inbound verification)
build on this one. This RFC ships first and is useful alone: a host can
sign and verify Standard Webhooks and call customer URLs safely without
either of them.

## Motivation

- **Signing is locked inside detection.** `WebhookSigning`
  (`src/Tasselli.Detection.AspNetCore/WebhookSigning.cs:11`) is
  `internal static`. It parses `whsec_` secrets (`:18-39`), signs
  (`:43-48`) and builds the header for up to three secrets (`:53-65`), but
  has no verification. A host that sends its own webhooks copies it; a
  host that receives Standard Webhooks writes a verifier by hand, where a
  non-constant-time compare or a missing tolerance is a common mistake.
- **The SSRF guard is locked inside OpenID Connect.**
  `src/Tasselli.Authentication.OpenIdConnect/ExternalHttpClientPolicy.cs`
  has the right core: its `ConnectCallback` (`:183-225`) resolves the
  host once, refuses the request when any address is not public, and
  connects to an address it checked, with `UseProxy = false` (`:179`) and
  no redirects (`:177`, `:261-264`). It cannot serve a URL a tenant picks:
  - `Validate` requires 1 to 32 fixed `AllowedOrigins` (`:122-127`), so
    there is no "any public destination" mode and no list that changes
    per request (a sandbox that may reach only its registered endpoints);
  - it lives in an OpenID Connect package a webhook or integration host
    should not reference;
  - its connect timeout (10 seconds, `:182`) covers all candidates
    together, and every resolved address is tried in turn (`:198-222`).
- **The address rule has gaps.** `IsPublicAddress` (`:51-89`) refuses
  0/8, 10/8, 127/8, everything from 224.0.0.0 up, 169.254/16, 172.16/12,
  192.168/16, 100.64/10, 198.18/15, 192.0.0.0/24, 192.0.2.0/24,
  198.51.100.0/24 and 203.0.113.0/24 for IPv4, and for IPv6 everything
  outside 2000::/3 plus 2002::/16, 2001::/32, 2001:db8::/32 and 3fff::/20.
  The six documentation and IETF blocks in that list were added on `main`
  as a bug fix (`37a0a967`). Other blocks of the IANA special-purpose
  registries are still accepted; they are added here (see
  [Address rule](#address-rule)).

## Guide-level explanation

### Sign and verify

```csharp
string secret = StandardWebhookSigner.GenerateSecret();       // "whsec_..." for the receiver, shown once
if (!StandardWebhookSigner.TryParseSecret(secret, out byte[] key))
    throw new InvalidOperationException("Invalid webhook secret.");

long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
string header = StandardWebhookSigner.SignatureHeader([key], messageId, timestamp, body);
```

On the receiving side:

```csharp
WebhookVerification result = StandardWebhookSigner.Verify(
    keys, request.Headers["webhook-id"], request.Headers["webhook-timestamp"],
    body, request.Headers["webhook-signature"], DateTimeOffset.UtcNow,
    StandardWebhookSigner.DefaultTolerance);
if (result != WebhookVerification.Valid) return Results.Unauthorized();
```

[RFC 0014](0014-inbound-webhook-verification.md) wraps this in an endpoint
filter with replay protection; this API is for hosts that need only the
check.

### Call a URL a customer chose

```csharp
HttpClient client = GuardedHttpClientFactory.Create(new GuardedHttpOptions
{
    Destinations = GuardedDestinations.AnyPublic,
});
```

A sandbox environment that may reach only endpoints its tenant registered:

```csharp
HttpClient client = GuardedHttpClientFactory.Create(new GuardedHttpOptions
{
    Destinations = GuardedDestinations.AllowList,
    AllowAsync = (request, ct) => registry.IsRegisteredAsync(
        request.Options.TryGetValue(SandboxKey, out string? sandbox) ? sandbox : null,
        request.RequestUri!, ct),
});
```

A request to a private, loopback or other special-purpose address, a
redirect, or a URL the callback refuses ends in
`GuardedDestinationException`, whose message never says which check
failed.

## Reference-level explanation

Not implemented. Line references are to `main` at `37a0a967`.

### Decisions

1. Both types go into `Tasselli.Kernel` (namespaces
   `Tasselli.Kernel.Webhooks` and `Tasselli.Kernel.Net`). They need only
   `System.Security.Cryptography` and `System.Net`. Detection reaches
   Kernel through `Tasselli.Kernel.AspNetCore`, and OpenID Connect through
   `Tasselli.Application`, so neither gains a dependency.
2. The signer keeps today's wire bytes; a golden test pins detection's
   output before and after the move.
3. Verification computes the MAC before it judges the timestamp, so a
   stale timestamp is reported only for an authenticated message.
4. The guarded client refuses by default: public addresses only, `https`
   only, ports 443 and 8443, no proxy, no redirects.
5. OpenID Connect keeps its public API, its exception types and messages,
   its DNS errors and its timings (see
   [OpenID Connect on the shared core](#openid-connect-on-the-shared-core)).
6. Mixed-version fleets are out of scope.

### Standard Webhooks signer

```csharp
public static class StandardWebhookSigner
{
    public const string SecretPrefix = "whsec_";
    public const int MinimumSecretBytes = 24;
    public const int MaximumSecretBytes = 64;
    public const int GeneratedSecretBytes = 32;
    public const int MaximumSecrets = 3;
    public static readonly TimeSpan DefaultTolerance = TimeSpan.FromMinutes(5);

    /// <summary>The key of a "whsec_" secret: the base64 of 24 to 64 bytes.</summary>
    public static bool TryParseSecret(string? secret, out byte[] key);

    /// <summary>A new "whsec_" secret of 32 random bytes.</summary>
    public static string GenerateSecret();

    /// <summary>"v1," and the base64 HMAC-SHA256 of id + "." + timestamp + "." + body.</summary>
    public static string Sign(ReadOnlySpan<byte> key, string id, long timestamp, ReadOnlySpan<byte> body);

    /// <summary>The webhook-signature value: one signature per key, separated by spaces; 1 to 3 keys.</summary>
    public static string SignatureHeader(IReadOnlyList<byte[]> keys, string id, long timestamp, ReadOnlySpan<byte> body);

    public static WebhookVerification Verify(
        IReadOnlyList<byte[]> keys,
        string? id,
        string? timestamp,
        ReadOnlySpan<byte> body,
        string? signatureHeader,
        DateTimeOffset now,
        TimeSpan tolerance);
}

public enum WebhookVerification
{
    Valid = 0,
    MissingHeader = 1,      // id, timestamp or signature absent or empty
    Malformed = 2,          // id over 256 characters, timestamp not digits, header over 8 KiB, more than 16 entries
    NoMatch = 3,            // no v1 signature matched any key
    OutsideTolerance = 4,   // a signature matched, but |now - timestamp| > tolerance
}
```

Rules:

- `Sign` keeps the behavior of `WebhookSigning` (`:43-48`).
  `TryParseSecret` keeps its parsing (`:18-39`) but accepts keys of 24 to
  64 bytes, the range of the Standard Webhooks specification ("Between 24
  bytes (192 bits) and 64 bytes (512 bits)"), instead of at least 32;
  `GenerateSecret` still makes 32 bytes. The detection sink keeps its own
  rule, at least 32 bytes with no maximum. This was settled
  after acceptance (see [Unresolved questions](#unresolved-questions)).
  `SignatureHeader` refuses an empty key list or more than 3 keys.
- `Verify`:
  1. checks presence and shape. The timestamp is parsed with
     `long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture)`,
     so signs, spaces and exponents are refused;
  2. computes one MAC per key (at most 3) over the content;
  3. splits the header on spaces, skips entries whose version is not
     `v1` (the specification lets a sender add others, such as `v1a`),
     decodes each `v1` value and compares it with each MAC through
     `CryptographicOperations.FixedTimeEquals`;
  4. returns `NoMatch` when nothing matched, then `OutsideTolerance` when
     the timestamp is too far in either direction, else `Valid`.

  `Verify` hashes the whole body it is given. A caller that uses it
  directly must bound the body size before reading it into memory and
  calling `Verify`; the RFC 0014 filter does so with `MaximumBodyBytes`.

  Computing the MAC first costs at most three HMACs per request and means
  a caller can treat `OutsideTolerance` as an authenticated replay, not as
  noise any client can produce.
- `tolerance` is 1 second to 1 hour.
- Nothing here logs, and no type holds a key in `ToString`.

Detection keeps `WebhookSinkOptions` and its validation
(`WebhookAlertSink.cs:26-81`); `WebhookSigning` is deleted and
`WebhookAlertSink` calls the public type.

### Guarded HTTP client

```csharp
public enum GuardedDestinations
{
    AnyPublic = 0,   // every address the address rule admits
    AllowList = 1,   // only requests AllowAsync admits; the address rule still applies
}

public enum GuardedAddressFamilies { Any = 0, IPv4Only = 1, IPv6Only = 2 }

public enum GuardedPrivateNetwork
{
    Refuse = 0,          // the full address rule
    AllowPrivate = 1,    // private-use, shared and unique-local ranges become reachable;
                         // unspecified, loopback and link-local stay refused
}

public enum GuardedOverflow { Truncate = 0, Fail = 1 }

public enum GuardedRefusal { Url = 0, NotAllowed = 1, NonPublicAddress = 2, NoAddress = 3, Unreachable = 4, Overflow = 5 }

public sealed class GuardedHttpOptions
{
    public GuardedDestinations Destinations { get; set; }                       // AnyPublic
    public Func<HttpRequestMessage, CancellationToken, ValueTask<bool>>? AllowAsync { get; set; }
    public bool RequireHttps { get; set; } = true;
    public ImmutableArray<int> AllowedPorts { get; set; } = [443, 8443];       // empty: 1 to 65535
    public GuardedAddressFamilies AddressFamilies { get; set; }                 // Any
    public GuardedPrivateNetwork PrivateNetwork { get; set; }                   // Refuse
    public int MaximumCandidates { get; set; } = 4;                             // 1 to 16
    public TimeSpan ConnectTimeoutPerCandidate { get; set; } = TimeSpan.FromSeconds(3); // 100 ms to 30 s
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);           // 1 to 120 s
    public int MaximumResponseBytes { get; set; } = 65_536;                     // 0 to 16 MiB
    public GuardedOverflow ResponseOverflow { get; set; }                       // Truncate
    public int MaximumResponseHeadersKilobytes { get; set; } = 32;              // 1 to 256
    public TimeSpan PooledConnectionLifetime { get; set; } = TimeSpan.FromMinutes(2);
    public TimeSpan PooledConnectionIdleTimeout { get; set; } = TimeSpan.FromSeconds(30);
    public int MaxConnectionsPerServer { get; set; } = 4;                       // 1 to 256
    public ImmutableArray<X509Certificate2> ExclusiveTrustedRoots { get; set; } = []; // empty: the system roots
}

public static class GuardedHttpClientFactory
{
    public static HttpClient Create(GuardedHttpOptions options);
    public static bool IsPublicAddress(IPAddress address);
}

public static class GuardedHttpTestClient
{
    public static HttpClient Create(
        GuardedHttpOptions options, int receiverPort, IReadOnlyDictionary<string, IPAddress[]> names);
}

/// <summary>Every refusal. The message is the same for all; Reason is for the caller's code, never for a tenant.</summary>
public sealed class GuardedDestinationException : HttpRequestException
{
    public GuardedRefusal Reason { get; }
}
```

`Create` validates the options and throws `ArgumentException` for any
value out of range, for `AllowList` without `AllowAsync`, or for
`AllowAsync` in `AnyPublic` mode.

The handler, in order:

1. **Before the network** (reason `Url` or `NotAllowed`):
   - the request URI is absolute, at most 2048 characters, without user
     info or fragment, `https` unless `RequireHttps` is off, on an
     allowed port;
   - the host is not a single label (`intranet`), and does not end in
     `.localhost`, `.local`, `.internal` or `.home.arpa`;
   - no `Host` header override; HTTP version at most 2 and never
     `RequestVersionOrHigher` (as `:246-249`);
   - an IP literal host passes the address rule;
   - in `AllowList` mode `AllowAsync` answers true; an exception from it
     refuses.
2. **Connect.** A `SocketsHttpHandler` with `UseProxy = false`,
   `AllowAutoRedirect = false`, `UseCookies = false`, the pooling options,
   and a `ConnectCallback` that:
   - resolves the name once, keeping the addresses of the chosen
     families; none left is `NoAddress`;
   - refuses with `NonPublicAddress` when **any** address fails the rule,
     so a name that mixes public and private answers is refused, as
     today;
   - tries at most `MaximumCandidates` addresses in order, each with its
     own `ConnectTimeoutPerCandidate`, and connects the socket to the
     address it checked, so a second resolution cannot swap it (the DNS
     rebinding defense). All failing is `Unreachable`. TLS still validates
     the certificate against the host name.
   - A DNS error is `NoAddress`.
3. **Response.** A 3xx is returned to the caller as it is and never
   followed. At most `MaximumResponseBytes` of the body are read. With
   `Truncate` the rest is dropped and the connection closed; with `Fail`
   a longer body throws with reason `Overflow`.

Every refusal throws `GuardedDestinationException` with one fixed message.
`Reason` lets the caller's code tell a non-public answer from a name that
does not resolve, for logs and detection signals; a caller that shows
errors to a tenant must not show it, or the client becomes an oracle of
the internal network. The guide says so.

`AllowPrivateNetwork` of `ExternalHttpClientPolicy` is not
`GuardedPrivateNetwork.AllowPrivate`: the OpenID Connect option admits
every address, loopback included, and keeps doing so (see below).
`AllowPrivate` is for hosts that call services on an isolated network;
such hosts should prefer `AllowList` with the exact endpoints.

#### Address rule

`IsPublicAddress` maps an IPv4-mapped IPv6 address to IPv4, then refuses
every block of the IANA special-purpose registries, multicast and the
reserved range.

- **IPv4**, as of the registry update of 2026-12-08: 0.0.0.0/8,
  10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12,
  192.0.0.0/24, 192.0.2.0/24, 192.31.196.0/24, 192.52.193.0/24,
  192.88.99.0/24, 192.168.0.0/16, 192.175.48.0/24, 198.18.0.0/15,
  198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 and
  255.255.255.255/32.
- **IPv6**, as of the registry update of 2025-10-09: everything outside
  2000::/3 (which covers ::/128, ::1/128, 64:ff9b::/96, 64:ff9b:1::/48,
  100::/64, 100:0:0:1::/64, 5f00::/16, fc00::/7, fe80::/10 and ff00::/8),
  and inside it 2001::/23, 2001:db8::/32, 2002::/16, 2620:4f:8000::/48 and
  3fff::/20.

IANA marks some of these globally reachable (the AS112, AMT and anycast
assignments, ORCHIDv2, 64:ff9b::/96). No ordinary HTTPS endpoint lives
there, so the rule refuses the whole registry rather than its "not
globally reachable" subset; NAT64 is an open question.

Compared with `main` (`37a0a967`), the blocks this RFC adds are
192.31.196.0/24, 192.52.193.0/24, 192.88.99.0/24, 192.175.48.0/24, every
block in 2001::/23 other than 2001::/32 (anycast, benchmarking, AMT,
AS112, ORCHID, drone entity tags) and 2620:4f:8000::/48.

With `GuardedPrivateNetwork.AllowPrivate`, 10/8, 100.64/10, 172.16/12,
192.168/16 and fc00::/7 become reachable. 0.0.0.0/8, 127.0.0.0/8,
169.254.0.0/16, ::/128, ::1/128 and fe80::/10 stay refused.

The blocks live in one table in the source, copied into the guide with the
registry dates. A test pins the first and last address of each block and
the addresses just outside it.

### OpenID Connect on the shared core

The OpenID Connect move is its own slice, delivered with the other two.
It replaces only `CreateHandler` (`ExternalHttpClientPolicy.cs:172-226`),
the `SocketsHttpHandler` and its `ConnectCallback`, with the shared
internal connect core. Everything else stays in OpenID Connect:
`Validate`, `PolicyHandler` with its pre-network checks, its 3xx refusal
and its `LoadIntoBufferAsync` of 1 MiB (`:231-278`), and `Create`'s 15
second timeout (`:106`).

The core takes internal settings that reproduce today's behavior exactly.
They are internal to `Tasselli.Kernel`, so Kernel declares
`[assembly: InternalsVisibleTo("Tasselli.Authentication.OpenIdConnect")]`,
as `src/Tasselli.Kernel.AspNetCore/Properties/AssemblyInfo.cs:3` already
grants internals across packages. Kernel has no `AssemblyInfo.cs` today;
the slice adds one.

| Setting | OpenID Connect value | Today |
| --- | --- | --- |
| Address rule | Full rule, or every address when `AllowPrivateNetwork` is true | `:189-196` |
| Candidates | Every resolved address, in order | `:198-222` |
| Connect timeout | `ConnectTimeout` 10 seconds for the whole connect | `:182` |
| Pooling | `PooledConnectionLifetime` 5 minutes | `:180` |
| Headers | `MaxResponseHeadersLength` 32 KB | `:181` |
| Proxy, redirects, cookies | Off | `:177-179` |
| Refusal in the connect callback (no address, any non-public address, all candidates failed) | `new InvalidOperationException("External HTTP request rejected.")`, which `SocketsHttpHandler` wraps in `HttpRequestException` | `:190-196`, `:224`, `:228-229` |
| DNS error | The `SocketException` of `Dns.GetHostAddressesAsync`, unchanged, wrapped by `SocketsHttpHandler` | `:185-188` |

So a caller sees the same exception types and messages:

- `InvalidOperationException("External HTTP request rejected.")` thrown
  from `SendAsync` for a pre-network refusal or a 3xx, pinned by
  `OnlyARedirectStatusIsRefused`
  (`tests/Tasselli.Authentication.OpenIdConnect.Tests/ExternalHttpClientPolicyTests.cs:283`);
- `HttpRequestException` whose inner exception is that
  `InvalidOperationException` for a connect refusal, pinned by
  `AssertRejected` (`:301`);
- the loopback refusal before connect, pinned by
  `tests/Tasselli.Authentication.OpenIdConnect.Tests/SecurityExternalAttackTests.cs:314`;
- the `InvalidOperationException` callers of the profile reader expect
  (`:481`).

These tests run unchanged in the slice. `ExternalHttpClientPolicy`,
`ExternalHttpClientFactory.Create` and `ExternalHttpClientFactory.IsPublicAddress`
keep their signatures; `IsPublicAddress` forwards to the Kernel rule.

The one behavior difference is the wider address rule: a provider
endpoint inside a special-purpose block is refused. No identity provider
publishes endpoints there.

### Migration notes

- No public member is removed or changed. `WebhookSigning` was internal.
- Detection: no wire change.
- OpenID Connect: same exceptions, messages, DNS errors and timings; a
  provider endpoint in one of the blocks the rule adds is refused.

### Test plan

- **Signer:**
  - the test vectors published with the Standard Webhooks reference
    libraries, for signing and verification;
  - detection's golden bytes before and after the move;
  - a changed byte in the id, the timestamp and the body, each `NoMatch`;
  - a signature under a removed key; `v1a` and unknown versions only;
    whitespace and empty entries; three keys with the match on the last;
    a fourth key refused by `SignatureHeader`;
  - 16 entries accepted, 17 `Malformed`; a header of 8 KiB and one byte
    more;
  - timestamps `+1`, ` 1`, `1e3`, `0x10` and a value over
    `long.MaxValue`, each `Malformed`; an empty timestamp is
    `MissingHeader`, as the enum says;
  - an empty key refused by `Sign`, `SignatureHeader` and `Verify`;
  - a valid signature just inside and just outside the tolerance, in both
    directions; a stale timestamp with a wrong signature is `NoMatch`, not
    `OutsideTolerance`;
  - a source scan that the comparison goes through `FixedTimeEquals`.
- **Guarded client:**
  - every block of the address table at its first and last address and
    just outside; IPv4-mapped forms; 6to4 and Teredo forms;
  - `AllowPrivate` admits 10.0.0.1 and fd00::1 and still refuses
    127.0.0.1, 0.0.0.0, 169.254.169.254, ::1 and fe80::1;
  - a name resolving to one public and one private address is refused;
  - DNS rebinding: a resolver stub that answers public first and private
    later is refused at connect, and the socket goes to the checked
    address when the stub changes after the check;
  - `AllowList`: callback false, true and throwing; options without a
    callback refused at `Create`;
  - `IPv4Only` and `IPv6Only`; `MaximumCandidates` stops after N; each
    candidate gets its own connect timeout (a blackholed first address
    and a live second one);
  - single-label and `.internal` hosts refused before the network;
  - a 302 returned and not followed; a body one byte over the limit with
    `Truncate` and with `Fail`;
  - `UseProxy` off with `HTTPS_PROXY` set in the environment;
  - one exception message for every reason, and the expected `Reason`
    for each;
  - with `ExclusiveTrustedRoots`, over real TLS on loopback: a private CA
    accepted with its root and refused without it, another CA, a wrong host
    name, date or usage, an intermediate sent and missing, and the address
    rule still applied;
  - `GuardedHttpTestClient` reaches only the listed names and its port, with
    the address rule and the denials applied to the listed addresses.
- **OpenID Connect:** the existing suites unchanged, including the tests
  cited above, plus a test that a DNS failure still surfaces as a
  `SocketException` inner exception.

### Delivery plan

Each slice carries its guide changes, the Italian copies and its
`CHANGELOG.md` entry ending with "(RFC 0012)".

1. **Signer.** `StandardWebhookSigner` in `Tasselli.Kernel`, detection
   moved onto it, the reference vectors; the intrusion detection guide
   points to the new type, and a short guide section shows signing and
   verifying.
2. **Guarded client.** `GuardedHttpClientFactory`, its options and the
   full address rule in `Tasselli.Kernel`; a guide page with both modes,
   the address table with the registry dates, and the advice to keep
   `Reason` away from tenants and to run such calls from a dedicated
   egress address.
3. **OpenID Connect on the shared core.** `CreateHandler` replaced, the
   compatibility settings above, the changelog line for the wider rule.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| SSRF to internal services | A customer URL points at a metadata endpoint or a private service | Address rule over the full special-purpose registries, checked on every connect and for IP literals; no proxy |
| DNS rebinding | The name resolves public at check time and private at connect | The check runs on the resolution the socket uses; the socket connects to the checked address |
| Redirect to an internal address | The endpoint answers 302 to a private address | Redirects never followed |
| Network oracle | A tenant learns which internal names exist from errors | One exception message; `Reason` documented as internal |
| Trust opened too wide | A private root lets its owner issue a certificate for any name | The roots apply to one client and replace the system roots; the address rule still applies |
| Test client in production | A host creates the test client by mistake | It resolves only the names in its code and reaches one port of 127.0.0.1; no option or registration selects it |
| Port scanning | Requests aimed at arbitrary ports of third parties | Ports 443 and 8443 by default |
| Private network opened too wide | A host turns on private ranges and exposes loopback or metadata | `AllowPrivate` keeps unspecified, loopback and link-local refused; `AllowList` recommended |
| Forged webhook | A receiver accepts a message it did not get from the sender | HMAC-SHA256 over id, timestamp and body; constant-time compare |
| Replay | A captured message is sent again later | Timestamp tolerance; replay within the tolerance is RFC 0014's receipt store |
| Timing leak on verification | A byte-by-byte compare reveals a valid MAC | `FixedTimeEquals` on decoded values, source-scanned |
| Compatibility regression | OpenID Connect changes exceptions or timings | Internal settings reproduce today's values; the existing tests pin them |

What an unauthenticated caller can learn: nothing new. Neither type has an
endpoint.

## Drawbacks

- Network code in `Tasselli.Kernel`, which so far holds primitives.
- The full address rule refuses NAT64 (64:ff9b::/96), so an IPv6-only
  host that reaches IPv4 through NAT64 cannot use the guarded client
  until an option checks the embedded address.
- Hosts behind a mandatory egress proxy cannot use it: the address check
  runs in the connect callback, which a proxy bypasses.
- Two existing packages change internally.

## Rationale and alternatives

- **A new package (`Tasselli.Net`).** Cleaner layering, one more package
  to version and reference. See the open questions.
- **Put both in a webhook package.** OpenID Connect and detection would
  depend on webhooks.
- **Widen `ExternalHttpClientPolicy` in place.** Keeps the code in an
  OpenID Connect package that integration hosts should not reference.
- **A proxy-based egress filter.** Needs infrastructure Tasselli does not
  own; recommended in the guide as an extra layer.
- **Do nothing.** Every host copies the signer and writes its own SSRF
  check, which is the check most often wrong.

## Prior art

- [Standard Webhooks](https://www.standardwebhooks.com): headers, signature
  and secret formats, verification advice and reference test vectors.
- IANA [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/)
  and [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/)
  Special-Purpose Address Registries.
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html):
  resolve and validate before connecting, block redirects, keep responses
  away from the user.

## Unresolved questions

None. The questions raised while the RFC was Proposed were settled at
acceptance:

- **Kernel or a new package:** `Tasselli.Kernel`, since neither consumer
  gains a dependency. The network code moves out if the kernel grows more
  of it.
- **NAT64:** 64:ff9b::/96 is refused. An option that checks the embedded
  IPv4 address can follow when an IPv6-only host asks for it.
- **Egress proxy:** not in this RFC. The guide says the guarded client
  never uses a proxy.
- **Detection sink on the guarded client:** no. Its endpoint is the
  operator's own configuration, and a private collector is legitimate
  there.

Settled after acceptance, during implementation:

- **Secret length:** `TryParseSecret` accepts 24 to 64 bytes, as the
  specification allows, so a receiver can read a compliant sender's
  secret, such as the 24 byte secret of the reference vectors.
  `GenerateSecret` keeps 32 bytes. The RFC first said at least 32.
- **Private certificate authorities**
  ([#38](https://github.com/fabricatorsltd/tasselli-dotnet/issues/38)):
  `ExclusiveTrustedRoots` replaces the system roots for one client, through
  the chain policy of its handler. .NET has no chain policy that adds roots to
  the system ones. A copy of the system store differs per platform, and a
  validation callback would decide trust in Tasselli code. Host name, dates and
  usage are checked as before, revocation is not checked, as with the system
  roots, and issuer certificates are not downloaded, since the server's
  certificate chooses that URL. The same holds without the option. `Create` refuses a certificate with a private
  key, one that is not a self-issued CA certificate, and a list with none valid
  now.
- **Tests of a product**
  ([#40](https://github.com/fabricatorsltd/tasselli-dotnet/issues/40)):
  `GuardedHttpTestClient` takes the names that resolve and one port, and
  connects only to that port of 127.0.0.1 after every rule has run. A public
  resolver and connect callback was refused, since it could send a production
  client anywhere. A type in a test assembly does not reach products, and a
  separate package would need access to the internals of `Tasselli.Kernel` for
  one method. The type is in `Tasselli.Kernel`, outside the options and
  dependency injection.

## Future possibilities

- Asymmetric Standard Webhooks signatures (`v1a`, Ed25519).
- A NAT64 option that checks the embedded IPv4 address.
- Outbound webhooks ([RFC 0013](0013-outbound-webhooks.md)) and inbound
  verification ([RFC 0014](0014-inbound-webhook-verification.md)).
