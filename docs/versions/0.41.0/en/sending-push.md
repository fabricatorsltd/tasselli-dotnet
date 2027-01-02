# Send a push to a phone

`Tasselli.Push` sends one push to one phone, through Apple Push Notification service
(APNs) or Firebase Cloud Messaging (FCM, HTTP v1), or to one
[browser](/tasselli-dotnet/0.41.0/en/sending-push#push-to-a-browser), through Web Push. You use your own keys.

It stores nothing and adds no route. Your application keeps the targets, decides what to
send and acts on the outcome. To have the targets kept for you, and to let another part of
your system push to a phone without seeing where it is, add
[`Tasselli.Push.EntityFrameworkCore`](/tasselli-dotnet/0.41.0/en/sending-push#keep-phones-behind-handles).

This is not [`AddTasselliApprovalPush`](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval).
That one wakes the app that approves a sign-in, through a waker of yours or a relay.

## Register the apps

An app has an Apple part, a Google part, a [web part](/tasselli-dotnet/0.41.0/en/sending-push#push-to-a-browser),
or several of them. The names are yours.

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
`HIGH`, or `NORMAL` for a [background push](/tasselli-dotnet/0.41.0/en/sending-push#background-pushes): the app
decides what to show.

`Target` is called before every attempt, so return the current one, or `null` to stop when
the reason for the push has ended. An exception of your callback reaches the caller. A
target is one of:

| Method | For |
| --- | --- |
| `PushTarget.ForApple` | A device token of APNs, with its environment |
| `PushTarget.ForFirebaseToken` | A Firebase registration token, sent as `token` |
| `PushTarget.ForFirebaseInstallation` | A Firebase installation id, sent as `fid` |
| `PushTarget.ForWeb` | A push subscription of a browser |

## Act on the outcome

| Outcome | What happened | What to do |
| --- | --- | --- |
| `Sent` | The push service took it. It may still not arrive. | Nothing. |
| `Gone` | The app is no longer there, or the browser is no longer subscribed. | Remove the target, if it is still the one your callback returned last. |
| `Rejected` | The target is called invalid. A wrong environment looks the same. For a browser, its address may not be called. | Check the environment, or `AllowedHosts`, before you remove it. |
| `Limited` | Too many requests. | Wait for `RetryAfter`, when it is set. |
| `Expired` | `ExpiresAt` passed before an attempt could start. | Nothing. |
| `Stopped` | Your callback returned `null`. | Nothing. |
| `Failed` | Network, server error, refused configuration, or an app or environment that is not configured. | Read `Reason`. |

`Reason` is a short word, safe to log: the one of the provider, such as `BadTopic` or
`SENDER_ID_MISMATCH`, or one of this package, such as `network`, `timeout` or
`app_not_configured`. For a browser every reason is one of this package: `vapid_refused` means
that it subscribed with another key, and nothing the service writes is kept.

`SendAsync` does not throw for what the push service or the network do. It throws for a request
that cannot be right, such as a payload that is not a JSON object, and when you cancel it.

## Time and retries

- `ExpiresAt` is absolute. No attempt starts at or after it, and the provider is told to
  drop the push then. For Google and for a browser this is the time left, in whole seconds, up
  to 28 days.
- `Budget` limits the whole send, access token and retries included. The default is 10
  seconds. One attempt takes at most 4 seconds, or half of the budget when that is less.
- A network error, an attempt that takes too long or a `5xx` is tried once more.
- A refused token of yours is renewed and tried once more, if a new one can be had. Apple
  accepts a new provider token only every 20 minutes.
- `429` is not tried again.

A retry can deliver a push twice, when the first attempt arrived and its answer did not.
Use `CollapseId`, or let the app ignore what it has already seen.

## Try a push

`Tasselli.Push.AspNetCore` has a page that sends one push by hand and shows the answer of
the push service with what it usually means:

```csharp
app.MapTasselliPushTestPage(); // http://localhost:<port>/push-test
```

Give it a handle of [your phones](/tasselli-dotnet/0.41.0/en/sending-push#keep-phones-behind-handles), an Apple
device token, a Firebase token or installation id, or the subscription of a browser as
JSON, then a title, a text and optional data. It uses the keys and the limits of the host.

- **Apple** shows the title and the text by itself.
- **Google and the web** get `title` and `body` as data, and your app or service worker
  shows them.

Outside the `Development` environment the call maps nothing. In development the page
answers only a browser on the same computer, under a local name, and refuses what a proxy
or an HTTP tunnel marks as passed on. It asks for no sign-in, and a plain TCP tunnel such as
`ssh -R`, or a proxy that adds no header, cannot be told from your own browser: do not open
the development port to others while the page is mapped.

## Call pushes

`Kind = PushKind.Call` sends a call push on Apple, to the topic `<bundle id>.voip`. The app
must report every such push as a call, or iOS stops delivering them. Allow it for an app
with `AllowCallPush`; without it the send throws. On Google this kind changes nothing. A
browser has no call push, and the send throws.

## Background pushes

`Kind = PushKind.Background` wakes the app and shows nothing. Apple gets the push type
`background` with priority 5, Google a message with priority `NORMAL`. A browser has none, and
the send throws. For Apple put only `content-available` in `aps`, with your own keys beside it:

```json
{ "aps": { "content-available": 1 }, "refresh": "orders" }
```

It may arrive late or never. Apple asks for two or three an hour at most, keeps only the
newest one that waits and does not wake an app that was closed by force. Google holds it back
while the phone sleeps. For Apple it is sent with an expiration of 0, so a phone that is off
never gets it: otherwise it could take the place of an alert that waits for the phone.

## Push to a browser

Browsers take pushes through Web Push. Each browser names its own push service, so there is
no account to open: you identify yourself with a key pair, called VAPID. Make one for each
app, once, and keep it in your secret store.

```csharp
VapidKeyPair keys = VapidKeys.Generate();
```

```csharp
options.Apps["shop"].Web = new()
{
    PrivateKey = configuration["Push:WebKey"]!,
    Subject = "mailto:push@example.com",
};
```

- `Subject` is where a push service can reach you: a `mailto:` or an `https:` address. Every
  service sees it.
- The browser needs the public key to subscribe: `VapidKeys.PublicKeyOf(privateKey)`. With a
  new key pair every browser has to subscribe again.

```js
// In the page, after a click. /push.js is the service worker.
await navigator.serviceWorker.register("/push.js");
const worker = await navigator.serviceWorker.ready;
const subscription = await worker.pushManager.subscribe({
  userVisibleOnly: true,
  applicationServerKey: publicKey,
});
await fetch("/push-subscription", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(subscription),
});
```

The body has `endpoint`, `keys.p256dh` and `keys.auth`. Store them as the target of the
signed-in person, as secrets: who has them can push to that browser.

```csharp
PushTarget target = PushTarget.ForWeb(
    subscription.Endpoint,
    subscription.Keys.P256dh,
    subscription.Keys.Auth
);
```

`ForWeb` throws an `ArgumentException` for a subscription that cannot be right, so answer 400
then. Send with `Platform = PushPlatform.Web`. The payload is any JSON object, up to 3993
bytes, and your service worker decides what to show:

```js
// push.js
self.addEventListener("push", (event) => {
  const { title, body, id, link } = event.data.json();
  event.waitUntil(
    self.registration.showNotification(title, { body, tag: id, data: link ?? "/" }),
  );
});
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(clients.openWindow(event.notification.data));
});
```

Every push must show a notification, or the browser may end the subscription. On an iPhone,
only a web app added to the Home Screen can subscribe.

The payload is encrypted for the browser, with a new key at each attempt. The push service
sees who you are, when you push, the size in steps of 256 bytes and the `Topic`, which is the
`CollapseId`, or a hash of it when it is longer than 32 characters or has others than
letters, digits, `-` and `_`.

### Choose which push services to call

The endpoint comes from a browser, so a caller can send you any address. The package calls
only https, on port 443 or 8443, on public addresses. It checks the address it connects to,
follows no redirect and uses no proxy of the system. What it does not call ends in `Rejected`
with `endpoint_refused`.

A caller can still make your server call any public host. Set the list of the services you
expect, and it cannot:

```csharp
options.Apps["shop"].Web!.AllowedHosts.Add("fcm.googleapis.com");
options.Apps["shop"].Web!.AllowedHosts.Add("*.push.services.mozilla.com");
options.Apps["shop"].Web!.AllowedHosts.Add("*.push.apple.com");
options.Apps["shop"].Web!.AllowedHosts.Add("*.notify.windows.com");
```

These are the services of Chrome, Firefox, Safari and Edge at the time of writing. The list is
empty by default, because a browser can use another one: look for `endpoint_refused` in your
logs after you set it. `*.example.com` allows what is below `example.com`, not `example.com`.

## Keep phones behind handles

`Tasselli.Push.EntityFrameworkCore` stores phones in your database and gives out handles.
A browser with its subscription is a phone here too.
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
No transaction of its own is open while it talks to the push service. A context that takes
its database from the current request, as in a host with one database for each tenant,
has to find it in a new scope too. Commit your own changes to a phone before you send to it:
the dead mark is written from another context and would wait for your transaction.

`Budget` covers everything here, the reads and the limiter included.

The outcomes are those of [`IPushSender`](/tasselli-dotnet/0.41.0/en/sending-push#act-on-the-outcome), with two more:

| Outcome | What happened |
| --- | --- |
| `UnknownHandle` | Never created, revoked, or the phone is removed. |
| `Asleep` | The phone is marked dead. It wakes when its target is replaced. |
| `Gone` | The package marked the phone dead, if its target is still the one tried. |
| `Rejected` | Nothing is marked. Check the environment, or `AllowedHosts` for a browser. |
| `Stopped` | `Content` answered `null`: `no_content`. Or the phone changed to another platform during the send: `platform_changed`. |
| `Failed` | As above, or `target_unreadable`, when the stored target does not open, or `key_unavailable`, when the keys cannot be read. |

Anyone can try handles on a route of yours. Limit there what a caller may try.

### Send the notifications to phones

The [notifications](/tasselli-dotnet/0.41.0/en/notifications#push) of Tasselli can reach these phones and browsers.
Allow push on a type, map its table as that guide says, and connect the two:

```csharp
builder.Services.AddTasselliPushPhones<ShopContext>();
builder.Services.AddTasselliPushNotifications();
builder.Services.AddScoped<IInboxPushDevices, ShopPushDevices>();
```

`ShopContext` must reach the phones with no request and no tenant, because the dispatcher
sends in the background. Where each tenant has its own database, keep the phones in one that
all tenants share: a handle looked up in the wrong database counts as unknown, and
`ForgetAsync` is called for a phone that still works. Or write your own `IInboxPushSender`,
which finds the tenant in `InboxPush.Scope`.

Your `IInboxPushDevices` keeps the handles of each person: `FindAsync` answers them and
`ForgetAsync` deletes one. A handle is a secret like a password, so store it encrypted
or in a place only this code reads. The dispatcher stores only its SHA-256.

Apple gets an alert with title, text and the default sound, and beside `aps` the keys `id`,
`type` and `link`. Google gets a data message with the strings `title`, `body`, `id`,
`type` and `link`, which your app shows itself. A browser gets the same five as JSON, for the
[service worker](/tasselli-dotnet/0.41.0/en/sending-push#push-to-a-browser) above. `body` and `link` can be missing.
A payload holds at most 4096 bytes, or 3993 for a browser: the
text is cut between two letters and ends with `...`, and a link that does not fit is left
out. The id is always there, so the app can read the notification from the inbox.

An Apple phone replaces a repeated push by its `CollapseId`. For a browser
it is the `Topic`, which replaces a push that still waits at the push service, and `tag` in the
service worker replaces one that is shown. For Google no collapse key is
sent, because it keeps only four for a phone that is off and would lose the others: let
your app use `id` as the tag of what it shows.

| Outcome of the handle | The notification |
| --- | --- |
| `Sent` | Sent. |
| `UnknownHandle` | `ForgetAsync` is called: this handle never works again. |
| `Gone`, `Asleep`, `Rejected` | This push ends. The handle stays, because it works again when the phone gets a new target. |
| `Limited`, `Failed`, `Stopped`, `Expired` | Tried again, up to the attempts and the age in the [notifications](/tasselli-dotnet/0.41.0/en/notifications#push) guide. |

The limits below count for notifications too. By default a handle takes 10 pushes in an
hour and 40 in a day: raise `HandleLimits` if your people get more, or the rest waits and
is dropped after `PushMaxAge`.

### Show an urgent push

A type that is [urgent](/tasselli-dotnet/0.41.0/en/notifications#urgent-pushes) changes the payload. Apple gets
`"interruption-level": "time-sensitive"` in `aps`. Google and a browser get the string
`"urgent": "true"` beside the other data. The priority stays high, as for every push that shows
something. Without the option the payload is as before.

- **iPhone.** Add the capability Time Sensitive Notifications to the app in Xcode. It is not the
  one for critical alerts, which Apple has to approve. Apple does not say what a push does without
  the capability, so do not expect it to pass a Focus. The person decides too: each Focus lets
  urgent notifications through only when its own setting allows them, under Settings, Focus, Apps.
  Otherwise the push goes to the notification centre without lighting the screen.
- **Android.** Make a notification channel for the urgent ones, with high importance, and choose it
  by the key. The importance is fixed when the app creates the channel; after that only the person
  changes it.

```kotlin
val channel = if (message.data["urgent"] == "true") "urgent" else "news"
```

Show every push you get with high priority. When many of them show nothing, Google lowers the
priority of the next ones for that phone, and the urgent ones then arrive late too.

### Take a notification off the phone

When a notification is withdrawn, or its person removes it, the phone gets a second push that
shows nothing. The [notifications](/tasselli-dotnet/0.41.0/en/notifications#take-a-push-off-the-devices) guide says
when, and what can keep it from working. It is a
[background push](/tasselli-dotnet/0.41.0/en/sending-push#background-pushes) with these keys, and never `title` or
`body`:

```json
{ "aps": { "content-available": 1 }, "remove": "<id>", "type": "shop.order.ready" }
```

Google gets `remove` and `type` as data. `remove` is the `id` of the push to clear.
Removals do not count against the limits below: there is one for each push that was sent. A
retry can repeat it, so clearing a notification that is already gone must do no harm.

On an iPhone, the app needs the background mode for remote notifications:

```swift
// Signing & Capabilities: Background Modes, Remote notifications.
func application(
    _ application: UIApplication,
    didReceiveRemoteNotification userInfo: [AnyHashable: Any]
) async -> UIBackgroundFetchResult {
    guard let id = userInfo["remove"] as? String else { return .noData }
    let center = UNUserNotificationCenter.current()
    let shown = await center.deliveredNotifications()
        .filter { $0.request.content.userInfo["id"] as? String == id }
    center.removeDeliveredNotifications(withIdentifiers: shown.map(\.request.identifier))
    return .newData
}
```

The identifier of a push is its `apns-collapse-id`, which is the id without dashes. The code
looks for the `id` in the payload, so it also finds a notification the app added itself.

On Android, show each push with its id as the tag, and cancel by the same tag:

```kotlin
override fun onMessageReceived(message: RemoteMessage) {
    val shown = NotificationManagerCompat.from(this)
    message.data["remove"]?.let { shown.cancel(it, 0); return }
    val id = message.data["id"] ?: return
    shown.notify(id, 0, build(message.data))
}
```

An app without the line with `remove` would show a notification with no text. Update the app
first, or turn the removal off with `PushRemovalWindow`.

A browser gets no such push. The service worker above uses the id as the `tag`, so an open page
can close what left the inbox:

```js
// After each read of the inbox: gone has the ids that are no longer in it.
const worker = await navigator.serviceWorker.ready;
for (const id of gone) {
  for (const shown of await worker.getNotifications({ tag: id })) shown.close();
}
```

In the app too, do the same each time it opens. It is what clears a notification whose removal
never arrived.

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

The endpoint of a browser is a secret too, and the package does not log its host either. The
metrics of .NET do name the hosts it calls and looks up, in `System.Net.Http` and
`System.Net.NameResolution`. Remove them with
[`RedactOutboundHttpDestinations`](/tasselli-dotnet/0.41.0/en/observability#keep-outbound-destinations-out-of-telemetry).
That option does not cover the `Experimental.System.Net` trace sources, which name them too:
do not collect those.

## Operations

The meter `Tasselli.Push` has the counter `tasselli.push.sends`, with the tags `platform`
(`apple`, `google` or `web`) and `outcome`. `AddTasselliObservability` subscribes it.

`Failed`, `Limited` and `Rejected` are logged with the name of the app, as errors when the
configuration is refused and as warnings otherwise.

## What has not been tried

The tests run against servers of their own on the local machine. By hand, normal and urgent
pushes arrived on an iPhone with the development service of Apple, on an Android phone with a
Firebase installation id, and in Chrome. On both phones a removal took the notification away.

Not tried: the production service of Apple, call pushes, a Firebase registration token, and
browsers other than Chrome. Try what you use with your own keys before you promise it to anyone.
