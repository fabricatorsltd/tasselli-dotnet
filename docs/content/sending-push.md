# Send a push to a phone

`Tasselli.Push` sends one push to one phone, through Apple Push Notification service
(APNs) or Firebase Cloud Messaging (FCM, HTTP v1). You use your own keys.

It stores nothing and adds no route. Your application keeps the targets, decides what to
send and acts on the outcome. To have the targets kept for you, and to let another part of
your system push to a phone without seeing where it is, add
[`Tasselli.Push.EntityFrameworkCore`](doc:sending-push#keep-phones-behind-handles).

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

## Keep phones behind handles

`Tasselli.Push.EntityFrameworkCore` stores phones in your database and gives out handles.
Who has a handle can push to one phone and learns nothing about it.

```csharp
builder.Services.AddDbContext<ShopContext>(options => options.UseNpgsql(connection));
builder.Services.AddTasselliPush(ConfigurePush);
builder.Services.AddTasselliPushPhones<ShopContext>();

// In ShopContext.OnModelCreating
modelBuilder.ApplyTasselliPushPhones();
```

It needs an `IBinarySecretProtector`, such as the one of
`AddTasselliDataProtection`, or one of your own. Generate the migration for the tables
`push_phones` and `push_handles`. The package runs on PostgreSQL, SQL Server and SQLite.

### Say who a phone is

The package does not know who a phone is or how it proves it. Keep that in a table of your
own with the same id, with a foreign key that cascades, so that a removed phone leaves no
row of yours behind.

```csharp
modelBuilder.Entity<Device>()
    .HasOne<PushPhoneRecord>()
    .WithOne()
    .HasForeignKey<Device>(device => device.Id)
    .OnDelete(DeleteBehavior.Cascade);
```

```csharp
string id = phones.Add(context, "shop", PushTarget.ForFirebaseInstallation(installationId));
context.Add(new Device { Id = id, UserId = userId });
await context.SaveChangesAsync(cancellationToken);
```

Every operation of `IPushPhones` runs on the context you pass and joins its current
transaction. Check first that the caller may act on the phone: an id is not a permission.

| Method | Does |
| --- | --- |
| `Add` | Adds a phone to the context, without saving. |
| `ReplaceTargetAsync` | Stores the new target and clears the dead mark. The day of last use stays. |
| `MarkUsedAsync` | Records today as the day of last use. Call it when the app shows it is there. |
| `RemoveAsync` | Removes the phone, its handles and your rows that cascade. |
| `CreateHandleAsync` | Creates a handle and saves it. The context must have no unsaved change. |
| `RevokeHandleAsync` | Revokes the handle with that tag. |
| `ForgetAsync` | Removes the phones silent or dead for too long. |

A phone has at most `HandlesPerPhone` handles, 50 by default, also when calls arrive at the
same moment. A handle is returned once, with a tag. Keep the tag to revoke the handle, and
give it to the app if it has to tell its handles apart.

### Push to a handle

```csharp
PushHandleResult result = await handles.SendAsync(
    new PushHandleRequest
    {
        Handle = handle,
        ExpiresAt = clock.GetUtcNow().AddMinutes(2),
        Content = phone => new PushContent
        {
            Payload = phone.Platform == PushPlatform.Apple
                ? $$$"""{"aps":{"alert":"Open the app"},"t":"{{{phone.Tag}}}"}"""
                : $$"""{"t":"{{phone.Tag}}"}""",
            CollapseId = phone.Tag,
        },
    },
    cancellationToken
);
```

`IPushHandleSender` reads the phone again before every attempt, in a service scope and a
context of its own, so a removed phone, a revoked handle or a new target count at once.
No transaction of its own is open while it talks to Apple or Google. A context that takes
its database from the current request, as in a host with one database for each tenant,
has to find it in a new scope too. Commit your own changes to a phone before you send to it:
the dead mark is written from another context and would wait for your transaction.

`Budget` covers everything here, the reads and the limiter included.

The outcomes are those of [`IPushSender`](doc:sending-push#act-on-the-outcome), with two more:

| Outcome | What happened |
| --- | --- |
| `UnknownHandle` | Never created, revoked, or the phone is removed. |
| `Asleep` | The phone is marked dead. It wakes when its target is replaced. |
| `Gone` | The package marked the phone dead, if its target is still the one tried. |
| `Rejected` | Nothing is marked. Check the environment. |
| `Stopped` | The phone changed to another platform during the send: `platform_changed`. |
| `Failed` | As above, or `target_unreadable`, when the stored target does not open, or `key_unavailable`, when the keys cannot be read. |

Anyone can try handles on a route of yours. Limit there what a caller may try.

### Limits

Each push counts against every limit, or against none when one is reached. `RetryAfter`
then says how long to wait, and `Reason` is `limit`.

| Option | Default | Counted for |
| --- | --- | --- |
| `HandleLimits` | 10 in an hour, 40 in a day | One handle. |
| `PhoneLimits` | 60 in a day | One phone, apart for each `Group` of the request. |
| `GroupLimits` | none | One group, over all phones. |

Name a `Group`, such as one product, so that the pushes of one do not use up what another
may send to the same phone. Without a group, the phone has one count. Take the group from
who the caller proved to be, never from the request: a caller that chooses it gets a new
count each time.

The windows are fixed and live in memory: with several instances each one counts for itself,
and a restart starts again. This is on purpose. A count in the database would be a history
of when each phone was woken. The built-in limiter keeps at most `LimiterWindows` windows,
100000 by default. Past that it logs one warning and forgets the ones that end soonest, so
the limits of an hour stop working before those of a day. With the default limits a push
opens up to 3 windows, so allow 3 for each handle in use in a day. To count in one place, register your own `IPushLimiter` before
`AddTasselliPushPhones`.

### Remove old phones

`ForgetAsync(context, silentFor, deadFor)` removes, in batches, the phones without a use
for longer than `silentFor` and those dead for `deadFor`. Call it from your own job, or
register the one of the package:

```csharp
builder.Services.AddTasselliPushPhoneSweep<ShopContext>();
```

It runs at start and then every hour, with 90 days of silence and 30 days of death by
default. A phone is silent when you never call `MarkUsedAsync` for it.

### What the database holds

For a phone: a random id, the app, the platform, the kind of target, the Apple environment,
the target sealed to the id, the day of last use and when it was found dead. For a handle:
its SHA-256, the phone and the tag. Nothing is written for a push that is sent, so the
database does not say when or how often a phone was woken.

The target is sealed with `IBinarySecretProtector` under `ProtectionAuthority`. A value
copied to another row does not open. Keep the keys outside this database.

A restored database brings back the phones and handles that were removed or revoked after
the backup, and old targets. Revoke them again, and let the apps send their targets.

## What stays out of logs

Handles, tags, targets, keys, access tokens and addresses that contain a target do not appear in logs,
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
