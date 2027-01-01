# Send a push to a phone

`Tasselli.Push` sends one push to one phone, through Apple Push Notification service
(APNs) or Firebase Cloud Messaging (FCM, HTTP v1). You use your own keys.

It stores nothing and adds no route. Your application keeps the targets, decides what to
send and acts on the outcome.

This is not [`AddTasselliApprovalPush`](doc:strong-authentication#wake-the-app-for-an-approval).
That one wakes the app that approves a sign-in, through a waker of yours or a relay.

## Register the apps

An app has an Apple part, a Google part or both. The names are yours.

```csharp
builder.Services.AddTasselliPush(options =>
{
    options.Apps["shop"] = new()
    {
        Apple = new()
        {
            TeamId = "ABCDE12345",
            BundleId = "com.example.shop",
            Production = new()
            {
                KeyId = "KEY1234567",
                PrivateKeyPem = configuration["Push:AppleKey"]!,
            },
        },
        Google = new()
        {
            ServiceAccountJson = configuration["Push:GoogleKey"]!,
        },
    };
});
```

- `PrivateKeyPem` is the text of the `.p8` file. `ServiceAccountJson` is the text of the
  JSON key of a service account that may send FCM messages. Read both from your secret
  store.
- `Production` serves apps from the App Store and TestFlight, `Development` apps installed
  by Xcode. The same key can serve both.
- `Address` replaces the address of the provider, for tests. It must be https.
- The `token_uri` of the service account is not read: the access token is always asked to
  Google, or to `Address`.

The host checks all of this when it starts. No error message quotes a key.

## Send

```csharp
PushResult result = await sender.SendAsync(
    new PushRequest
    {
        App = "shop",
        Platform = PushPlatform.Apple,
        Payload = """{"aps":{"alert":{"title":"Order shipped"}}}""",
        ExpiresAt = clock.GetUtcNow().AddMinutes(10),
        CollapseId = "order-42",
        Target = async token =>
            await phones.FindAsync(phoneId, token) is { } phone
                ? PushTarget.ForApple(phone.DeviceToken, ApplePushEnvironment.Production)
                : null,
    },
    cancellationToken
);
```

`Payload` is a JSON object. Apple receives it as it is. Google receives it as the `data` of
the message, so every value is a string. Messages to Google are data only, with priority
`HIGH`: the app decides what to show.

`Target` is called before every attempt, so return the current one, or `null` to stop when
the reason for the push has ended. An exception of your callback reaches the caller. A
target is one of:

| Method | For |
| --- | --- |
| `PushTarget.ForApple` | A device token of APNs, with its environment |
| `PushTarget.ForFirebaseToken` | A Firebase registration token, sent as `token` |
| `PushTarget.ForFirebaseInstallation` | A Firebase installation id, sent as `fid` |

## Act on the outcome

| Outcome | What happened | What to do |
| --- | --- | --- |
| `Sent` | Apple or Google took it. It may still not arrive. | Nothing. |
| `Gone` | The app is no longer there. | Remove the target, if it is still the one your callback returned last. |
| `Rejected` | The target is called invalid. A wrong environment looks the same. | Check the environment before you remove it. |
| `Limited` | Too many requests. | Wait for `RetryAfter`, when it is set. |
| `Expired` | `ExpiresAt` passed before an attempt could start. | Nothing. |
| `Stopped` | Your callback returned `null`. | Nothing. |
| `Failed` | Network, server error, refused configuration, or an app or environment that is not configured. | Read `Reason`. |

`Reason` is a short word, safe to log: the one of the provider, such as `BadTopic` or
`SENDER_ID_MISMATCH`, or one of this package, such as `network`, `timeout` or
`app_not_configured`.

`SendAsync` does not throw for what Apple, Google or the network do. It throws for a request
that cannot be right, such as a payload that is not a JSON object, and when you cancel it.

## Time and retries

- `ExpiresAt` is absolute. No attempt starts at or after it, and the provider is told to
  drop the push then. For Google this is the time left, in whole seconds, up to 28 days.
- `Budget` limits the whole send, access token and retries included. The default is 10
  seconds. One attempt takes at most 4 seconds, or half of the budget when that is less.
- A network error, an attempt that takes too long or a `5xx` is tried once more.
- A refused token of yours is renewed and tried once more, if a new one can be had. Apple
  accepts a new provider token only every 20 minutes.
- `429` is not tried again.

A retry can deliver a push twice, when the first attempt arrived and its answer did not.
Use `CollapseId`, or let the app ignore what it has already seen.

## Call pushes

`Kind = PushKind.Call` sends a call push on Apple, to the topic `<bundle id>.voip`. The app
must report every such push as a call, or iOS stops delivering them. Allow it for an app
with `AllowCallPush`; without it the send throws. On Google the kind changes nothing.

## What stays out of logs

Targets, keys, access tokens and addresses that contain a target do not appear in logs,
exceptions, activities or `ToString()`. The package does not use `IHttpClientFactory`,
whose logs hold the address of each request, follows no redirect and sends no trace header.
The .NET event source `System.Net.Http` does carry request paths, so do not collect it
where device tokens must not be recorded.

## Operations

The meter `Tasselli.Push` has the counter `tasselli.push.sends`, with the tags `platform`
(`apple` or `google`) and `outcome`. `AddTasselliObservability` subscribes it.

`Failed`, `Limited` and `Rejected` are logged with the name of the app, as errors when the
configuration is refused and as warnings otherwise.

## What has not been tried

The tests run against servers of their own on the local machine. The package has not sent a
push through the real services of Apple or Google. Try it with your keys and a phone before
you promise it to anyone.
