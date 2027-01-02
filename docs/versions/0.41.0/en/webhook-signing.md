# Sign and verify Standard Webhooks

`StandardWebhookSigner` in `Tasselli.Kernel` (namespace
`Tasselli.Kernel.Webhooks`) signs and verifies messages in the
[Standard Webhooks](https://www.standardwebhooks.com) layout, version `v1`
(HMAC-SHA256). The detection webhook sink signs with it. Use it when your
product sends its own webhooks, or receives webhooks from a sender that follows
the specification. It has no endpoint, no options and no registration; a host
that does not call it sees no change.

## Secrets

A secret is `whsec_` and the base64 of the key. `GenerateSecret()` returns a
new secret of 32 random bytes; show it to the receiver once and keep it in your
secret store. `TryParseSecret` reads the key of a secret and refuses anything
that is not `whsec_` and the base64 of 24 to 64 bytes, the range the
specification gives, so it reads the secret of any compliant sender.

```csharp
string secret = StandardWebhookSigner.GenerateSecret();
if (!StandardWebhookSigner.TryParseSecret(secret, out byte[] key))
{
    throw new InvalidOperationException("Invalid webhook secret.");
}
```

## Sign a message

The signature covers the message id, the timestamp in unix seconds and the body
bytes: `v1,` and the base64 HMAC-SHA256 of `id.timestamp.body`. Send the three
Standard Webhooks headers with the exact bytes you signed.

```csharp
long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
string header = StandardWebhookSigner.SignatureHeader([key], messageId, timestamp, body);

request.Headers.TryAddWithoutValidation("webhook-id", messageId);
request.Headers.TryAddWithoutValidation(
    "webhook-timestamp", timestamp.ToString(CultureInfo.InvariantCulture));
request.Headers.TryAddWithoutValidation("webhook-signature", header);
```

`SignatureHeader` takes 1 to 3 keys and writes one signature per key, separated
by spaces. To rotate a secret, sign with the old and the new key, update the
receiver, then drop the old key. A retry of the same message keeps the id and
takes a new timestamp and signature.

An id can hold dots, but no part after a dot can read as a unix time, a number
from 1000000000 to 9999999999: `order.42` is fine, `order.1799999990` is not.
`SignatureHeader` throws `ArgumentException` for such an id, and `Verify` answers
`Malformed`.

## Verify a message

```csharp
WebhookVerification result = StandardWebhookSigner.Verify(
    keys, request.Headers["webhook-id"], request.Headers["webhook-timestamp"],
    body, request.Headers["webhook-signature"], DateTimeOffset.UtcNow,
    StandardWebhookSigner.DefaultTolerance);
if (result != WebhookVerification.Valid) return Results.Unauthorized();
```

| Result | Meaning |
| --- | --- |
| `Valid` | A `v1` signature matched one of the keys and the timestamp is within the tolerance |
| `MissingHeader` | The id, the timestamp or the signature is absent or empty |
| `Malformed` | The id is over 256 characters or has a part after a dot that reads as a unix time, the timestamp is not plain digits, or the signature header is over 8 KiB or has more than 16 entries |
| `NoMatch` | No `v1` signature matched any key |
| `OutsideTolerance` | A signature matched, but the timestamp is further from now than the tolerance |

- `Verify` computes the MAC and compares it in constant time before it judges
  the timestamp, so `OutsideTolerance` means an authenticated message that came
  too late or too early, such as a replay. Every other refusal can come from
  anyone.
- Entries of another version, such as `v1a`, are skipped; a header without a
  `v1` signature that matches is `NoMatch`.
- The tolerance is 1 second to 1 hour, counted in whole seconds;
  `DefaultTolerance` is 5 minutes, as the specification recommends. It applies
  in both directions.
- Every key must hold at least one byte; an empty key throws
  `ArgumentException`. Check the answer of `TryParseSecret`, which gives an
  empty key when it refuses a secret.
- `Verify` hashes the whole body it is given. Bound the request body size
  before you read it into memory.
- The tolerance does not stop a replay inside the window. Remember the ids you
  accepted for twice the tolerance and refuse a repeated id. On an ASP.NET Core
  endpoint, a [receiver](/tasselli-dotnet/0.41.0/en/inbound-webhooks) does both.
- Nothing here logs, and no type holds a key.

Answer every refusal with the same status and body, so a sender cannot tell a
wrong key from a malformed header.
