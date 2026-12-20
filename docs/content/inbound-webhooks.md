# Receive webhooks

A receiver checks the webhooks your product receives from payment providers,
signing services and other applications. It verifies a Standard Webhooks
signature or a provider's own HMAC format on the exact body bytes, before the
body is bound, and enforces a timestamp tolerance. `WebhookReceiverOptions`
lives in `Tasselli.Webhooks.AspNetCore`, the schemes and `WebhookReceiverKeys`
in `Tasselli.Webhooks`. Nothing is registered unless the host adds a receiver;
a host that does not sees no change.

Terms: a **receiver** is a named configuration; a **receipt** is the record
that a message id of a receiver and partition was processed.

## Options

| Option | Default | Range |
| --- | --- | --- |
| `Scheme` | `WebhookScheme.Standard` | `Standard` or `WebhookScheme.Hmac(...)` |
| `Secrets` | empty | 1 to 3 secrets, shared by every request, under the empty partition |
| `SecretsAsync` | null | Finds the keys and the partition of one request; null answers 401 |
| `Tolerance` | 5 minutes | 1 second to 1 hour, in both directions |
| `ReplayWindow` | 24 hours | At least twice `Tolerance`, at most 30 days |
| `ProcessingLease` | 5 minutes | 30 seconds to 1 hour |
| `MaximumBodyBytes` | 256 KiB | 1 KiB to 4 MiB |

Set `Secrets` or `SecretsAsync`, not both. Start fails on any option outside
its range, on a secret that does not parse and on an HMAC format that
contradicts itself.

For `Standard`, a secret is a `whsec_` secret of 24 to 64 bytes, as in
[Sign and verify Standard Webhooks](doc:webhook-signing). For an HMAC scheme, a
secret is used as its UTF-8 bytes, the way providers with their own format
hand them out. `SecretsAsync` returns the key bytes directly, in a
`WebhookReceiverKeys` with the partition the receipts of the request are kept
under, such as the tenant whose secrets they are:

```csharp
receiver.SecretsAsync = async (http, ct) =>
{
    string tenant = (string)http.Request.RouteValues["tenant"]!;
    return await secrets.ForTenantAsync(tenant, ct) is { } keys
        ? new WebhookReceiverKeys(Partition: tenant, keys)
        : null;                                // unknown tenant: 401
};
```

A partition holds 0 to 200 ASCII letters, digits, `.`, `_`, `:`, `/` or `-`;
the keys are 1 to 3 non-empty byte arrays. `WebhookReceiverKeys.ToString()`
writes no key.

## Schemes

`WebhookScheme.Standard` reads `webhook-id`, `webhook-timestamp` and
`webhook-signature` and verifies them with `StandardWebhookSigner.Verify`. The
message id must be 1 to 256 printable ASCII characters.

`WebhookScheme.Hmac` describes a provider's own format. The settings are
copied when the scheme is built.

```csharp
receiver.Scheme = WebhookScheme.Hmac(hmac =>
{
    hmac.Layout = HmacLayout.Combined;        // "t=1797588000,v1=5257a8..."
    hmac.SignatureHeader = "Provider-Signature";
    hmac.Encoding = HmacEncoding.Hex;
    hmac.SignedContent = HmacSignedContent.TimestampDotBody;
});
```

| Setting | Values | Notes |
| --- | --- | --- |
| `Layout` | `Separate` (default), `Combined` | `Separate`: one signature in `SignatureHeader`; `Combined`: one header of `key=value` pairs |
| `SignatureHeader` | A header name | Required |
| `SignaturePrefix` | Text or null | `Separate` only, such as `sha256=`; a signature without it is malformed |
| `TimestampKey` | `t` | `Combined` only |
| `SignatureKey` | `v1` | `Combined` only; may repeat, and any one may match |
| `TimestampHeader` | A header name or null | `Separate` only; required when the timestamp is signed, refused otherwise |
| `IdHeader` | A header name or null | Required with `IdDotTimestampDotBody`, refused otherwise |
| `Encoding` | `Hex` (default), `Base64` | Hex is read in either case |
| `Algorithm` | `Sha256` (default), `Sha512` | SHA-1 is not offered |
| `SignedContent` | `Body` (default), `TimestampDotBody`, `IdDotTimestampDotBody` | The timestamp is signed as received |

The two common provider formats map like this:

| Provider format | Settings |
| --- | --- |
| A hex HMAC-SHA256 of the body behind `sha256=` in one header | `Separate`, `SignaturePrefix = "sha256="`, `Hex`, `Body` |
| A `t=...,v1=...` header signing the timestamp and the body | `Combined`, `Hex`, `TimestampDotBody` |
| An id, a timestamp and a signature header, all signed | `Separate`, `TimestampHeader`, `IdHeader`, `IdDotTimestampDotBody` |

- `Combined` reads at most 16 pairs; unknown keys are ignored, a pair without
  `=` or a repeated timestamp is malformed.
- A timestamp is plain digits, unix seconds: `+1`, `1e3` or an empty value is
  refused.
- The signature header is at most 8 KiB, and a message id 1 to 256 printable
  ASCII characters.
- A timestamp or an id that the format does not sign is refused at start: an
  unsigned timestamp proves nothing, and an unsigned id would let a captured
  request run again under a new id. A `Combined` format that signs the body
  only does not read its timestamp.

The MAC is computed once per key and every candidate signature is compared in
constant time before the timestamp is judged, as in `StandardWebhookSigner`: a
wrong signature is a forgery attempt from anyone, a valid signature outside the
tolerance is an authenticated replay.
