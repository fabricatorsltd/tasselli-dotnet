using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Push.EntityFrameworkCore;

namespace Tasselli.Push.Tests;

// The notification dispatcher over the phones behind handles.
public sealed class PushNotificationTests
{
    private static readonly Guid Id = new(
        "0f8fad5b-d9cb-469f-a165-70867728950e"
    );

    [Fact]
    public async Task Apple_gets_an_alert_with_the_id_the_type_and_the_link()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));

        InboxPushResult result = await SendAsync(host, handle);

        Assert.Equal(new InboxPushResult(InboxPushOutcome.Sent), result);
        Received sent = Assert.Single(host.Providers.Sends);
        Assert.Equal(
            """{"aps":{"alert":{"title":"Perché","body":"È pronto"},"sound":"default"},"id":"0f8fad5b-d9cb-469f-a165-70867728950e","type":"shop.order.ready","link":"/orders/1"}""",
            sent.Body
        );
        Assert.Equal(Id.ToString("N"), sent.Headers["apns-collapse-id"]);
        Assert.Equal(
            host.Clock.Now.AddMinutes(30)
                .ToUnixTimeSeconds()
                .ToString(CultureInfo.InvariantCulture),
            sent.Headers["apns-expiration"]
        );
    }

    [Fact]
    public async Task Google_gets_strings_and_no_collapse_key()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (_, string handle, _) = await host.PhoneAsync(
            PushTarget.ForFirebaseToken("gggg")
        );

        await SendAsync(host, handle);

        using var body = JsonDocument.Parse(
            Assert.Single(host.Providers.Sends).Body
        );
        JsonElement message = body.RootElement.GetProperty("message");
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["title"] = "Perché",
                ["body"] = "È pronto",
                ["id"] = Id.ToString("D"),
                ["type"] = "shop.order.ready",
                ["link"] = "/orders/1",
            },
            message
                .GetProperty("data")
                .Deserialize<Dictionary<string, string>>()
        );
        Assert.False(
            message.GetProperty("android").TryGetProperty("collapse_key", out _)
        );
    }

    // The names and the values are those the guide gives to the app.
    [Theory]
    [InlineData(
        PushPlatform.Apple,
        """{"aps":{"alert":{"title":"Perché","body":"È pronto"},"sound":"default","interruption-level":"time-sensitive"},"id":"0f8fad5b-d9cb-469f-a165-70867728950e","type":"shop.order.ready","link":"/orders/1"}"""
    )]
    [InlineData(
        PushPlatform.Google,
        """{"title":"Perché","body":"È pronto","urgent":"true","id":"0f8fad5b-d9cb-469f-a165-70867728950e","type":"shop.order.ready","link":"/orders/1"}"""
    )]
    [InlineData(
        PushPlatform.Web,
        """{"title":"Perché","body":"È pronto","urgent":"true","id":"0f8fad5b-d9cb-469f-a165-70867728950e","type":"shop.order.ready","link":"/orders/1"}"""
    )]
    public void An_urgent_push_says_so(PushPlatform platform, string payload) =>
        Assert.Equal(
            payload,
            PushNotificationPayload.Build(
                Push("h") with
                {
                    Urgent = true,
                },
                platform
            )
        );

    [Fact]
    public async Task Apple_removes_with_a_background_push()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));

        InboxPushResult result = await RemoveAsync(host, handle);

        Assert.Equal(new InboxPushResult(InboxPushOutcome.Sent), result);
        Received sent = Assert.Single(host.Providers.Sends);
        Assert.Equal(
            """{"aps":{"content-available":1},"remove":"0f8fad5b-d9cb-469f-a165-70867728950e","type":"shop.order.ready"}""",
            sent.Body
        );
        Assert.Equal("background", sent.Headers["apns-push-type"]);
        Assert.Equal("5", sent.Headers["apns-priority"]);
        Assert.Equal(Id.ToString("N"), sent.Headers["apns-collapse-id"]);
        Assert.Equal(
            host.Clock.Now.AddDays(1)
                .ToUnixTimeSeconds()
                .ToString(CultureInfo.InvariantCulture),
            sent.Headers["apns-expiration"]
        );
    }

    [Fact]
    public async Task Google_removes_with_data_of_normal_priority()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (_, string handle, _) = await host.PhoneAsync(
            PushTarget.ForFirebaseToken("gggg")
        );

        await RemoveAsync(host, handle);

        Assert.Equal(
            """{"message":{"token":"gggg","data":{"remove":"0f8fad5b-d9cb-469f-a165-70867728950e","type":"shop.order.ready"},"android":{"priority":"NORMAL","ttl":"86400s"}}}""",
            Assert.Single(host.Providers.Sends).Body
        );
    }

    [Fact]
    public async Task A_browser_gets_no_removal()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        using var browser = new Browser();
        (_, string handle, _) = await host.PhoneAsync(browser.Target);

        InboxPushResult result = await RemoveAsync(
            host,
            handle,
            Browsers(host)
        );

        Assert.Equal(new InboxPushResult(InboxPushOutcome.Refused), result);
        Assert.Empty(host.Providers.Sends);
    }

    [Fact]
    public async Task Removals_count_against_no_limit()
    {
        await using PhoneHost host = await PhoneHost.StartAsync(
            configure: options =>
                options.HandleLimits = [new(2, TimeSpan.FromHours(1))]
        );
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));
        await SendAsync(host, handle);

        for (int number = 0; number < 5; number++)
        {
            Assert.Equal(
                InboxPushOutcome.Sent,
                (await RemoveAsync(host, handle)).Outcome
            );
        }

        // The second of the two is still there, and no third.
        Assert.Equal(
            InboxPushOutcome.Sent,
            (await SendAsync(host, handle)).Outcome
        );
        Assert.Equal(
            InboxPushOutcome.Retry,
            (await SendAsync(host, handle)).Outcome
        );
        Assert.Equal(
            InboxPushOutcome.Sent,
            (await RemoveAsync(host, handle)).Outcome
        );
    }

    [Fact]
    public async Task A_removal_ends_as_a_push_does()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(
                number == 1
                    ? Answer.Apple(429, "TooManyRequests")
                    : Answer.Apple(410, "Unregistered")
            );

        Assert.Equal(
            InboxPushOutcome.Retry,
            (await RemoveAsync(host, handle)).Outcome
        );
        Assert.Equal(
            InboxPushOutcome.Refused,
            (await RemoveAsync(host, handle)).Outcome
        );
        await host.WithAsync(context => host.Phones.RemoveAsync(context, id));
        Assert.Equal(
            InboxPushOutcome.Gone,
            (await RemoveAsync(host, handle)).Outcome
        );
    }

    // The names are those the service worker of the guide reads.
    [Fact]
    public async Task A_browser_gets_json_it_can_decrypt_and_a_topic()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        using var browser = new Browser();
        (_, string handle, _) = await host.PhoneAsync(browser.Target);

        InboxPushResult result = await SendAsync(
            host,
            handle,
            sender: Browsers(host)
        );

        Assert.Equal(new InboxPushResult(InboxPushOutcome.Sent), result);
        Received sent = Assert.Single(host.Providers.Sends);
        Assert.Equal(
            """{"title":"Perché","body":"È pronto","id":"0f8fad5b-d9cb-469f-a165-70867728950e","type":"shop.order.ready","link":"/orders/1"}""",
            browser.Decrypt(sent.Bytes)
        );
        Assert.Equal(Id.ToString("N"), sent.Headers["topic"]);
        Assert.Equal("1800", sent.Headers["ttl"]);
    }

    [Fact]
    public async Task A_browser_gets_as_much_text_as_it_takes()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        using var browser = new Browser();
        (_, string handle, _) = await host.PhoneAsync(browser.Target);

        InboxPushResult result = await SendAsync(
            host,
            handle,
            push => push with { Text = new string('x', 5000) },
            Browsers(host)
        );

        Assert.Equal(InboxPushOutcome.Sent, result.Outcome);
        string payload = browser.Decrypt(
            Assert.Single(host.Providers.Sends).Bytes
        );
        Assert.Equal(3993, Encoding.UTF8.GetByteCount(payload));
        using var json = JsonDocument.Parse(payload);
        Assert.EndsWith(
            "x...",
            json.RootElement.GetProperty("body").GetString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void A_platform_nobody_wrote_a_payload_for_is_refused() =>
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            PushNotificationPayload.Build(Push("h"), (PushPlatform)99)
        );

    [Theory]
    [InlineData(400, "BadDeviceToken", InboxPushOutcome.Refused)]
    [InlineData(429, "TooManyRequests", InboxPushOutcome.Retry)]
    [InlineData(503, "ServiceUnavailable", InboxPushOutcome.Retry)]
    public async Task The_answer_of_the_provider_becomes_an_outcome(
        int status,
        string reason,
        InboxPushOutcome outcome
    )
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(Answer.Apple(status, reason));

        Assert.Equal(outcome, (await SendAsync(host, handle)).Outcome);
    }

    // The handle outlives the target: the app comes back with a new one.
    [Fact]
    public async Task Only_a_handle_that_never_works_again_is_gone()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(
                number == 1 ? Answer.Apple(410, "Unregistered") : Answer.Ok
            );

        // Gone, then asleep.
        Assert.Equal(
            InboxPushOutcome.Refused,
            (await SendAsync(host, handle)).Outcome
        );
        Assert.Equal(
            InboxPushOutcome.Refused,
            (await SendAsync(host, handle)).Outcome
        );
        await host.WithAsync(context =>
            host.Phones.ReplaceTargetAsync(context, id, PhoneHost.Apple("bbbb"))
        );
        Assert.Equal(
            InboxPushOutcome.Sent,
            (await SendAsync(host, handle)).Outcome
        );
        await host.WithAsync(context => host.Phones.RemoveAsync(context, id));
        Assert.Equal(
            InboxPushOutcome.Gone,
            (await SendAsync(host, handle)).Outcome
        );
    }

    [Fact]
    public async Task A_limit_asks_to_wait_and_an_expired_push_to_try_again()
    {
        await using PhoneHost host = await PhoneHost.StartAsync(
            configure: options =>
                options.HandleLimits = [new(1, TimeSpan.FromMinutes(1))]
        );
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));
        await SendAsync(host, handle);
        host.Clock.Advance(TimeSpan.FromSeconds(20));

        Assert.Equal(
            new InboxPushResult(
                InboxPushOutcome.Retry,
                TimeSpan.FromSeconds(40)
            ),
            await SendAsync(host, handle)
        );
        Assert.Equal(
            InboxPushOutcome.Retry,
            (
                await SendAsync(host, handle, push =>
                    push with
                    {
                        ExpiresAt = host.Clock.Now,
                    }
                )
            ).Outcome
        );
    }

    [Theory]
    [InlineData("界", "a", true)]
    [InlineData("\"", "a", true)]
    [InlineData("👩‍👩‍👧", "a", true)]
    [InlineData("x", "界", false)]
    public void A_payload_is_cut_to_what_the_providers_take(
        string letter,
        string path,
        bool keepsLink
    )
    {
        string link = "/" + string.Concat(Enumerable.Repeat(path, 2000));
        InboxPush push = Push("h") with
        {
            Title = new string('界', 160),
            Text = string.Concat(Enumerable.Repeat(letter, 1000)),
            Link = link,
        };

        foreach (PushPlatform platform in Enum.GetValues<PushPlatform>())
        {
            string payload = PushNotificationPayload.Build(push, platform);

            Assert.InRange(
                Encoding.UTF8.GetByteCount(payload),
                1,
                PushNotificationPayload.MaximumBytes(platform)
            );
            using var json = JsonDocument.Parse(payload);
            JsonElement root = json.RootElement;
            Assert.Equal(Id.ToString("D"), root.GetProperty("id").GetString());
            Assert.Equal(
                keepsLink ? link : null,
                root.TryGetProperty("link", out JsonElement kept)
                    ? kept.GetString()
                    : null
            );
            JsonElement shown =
                platform == PushPlatform.Apple
                    ? root.GetProperty("aps").GetProperty("alert")
                    : root;
            Assert.Equal(push.Title, shown.GetProperty("title").GetString());
            string text = shown.GetProperty("body").GetString()!;
            if (letter == "x")
            {
                Assert.Equal(push.Text, text);
                continue;
            }
            // Whole letters, as many as fit, and a mark of the cut.
            Assert.EndsWith("...", text, StringComparison.Ordinal);
            string rest = text[..^3];
            Assert.Equal(0, rest.Length % letter.Length);
            Assert.Equal(
                string.Concat(
                    Enumerable.Repeat(letter, rest.Length / letter.Length)
                ),
                rest
            );
            Assert.InRange(
                PushNotificationPayload.MaximumBytes(platform)
                    - Encoding.UTF8.GetByteCount(payload),
                0,
                // As it is written, escaped where JSON or the encoder wants it.
                JsonSerializer.Serialize(letter).Length
            );
        }
    }

    // The package that sends measures what goes out, not only this adapter.
    [Fact]
    public async Task A_text_that_was_cut_is_sent()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (_, string apple, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));
        (_, string google, _) = await host.PhoneAsync(
            PushTarget.ForFirebaseToken("gggg")
        );

        foreach (string letter in new[] { "界", "\"", "x" })
        {
            foreach (string handle in new[] { apple, google })
            {
                InboxPushResult result = await SendAsync(host, handle, push =>
                    push with
                    {
                        Text = new string(letter[0], 5000),
                    }
                );
                Assert.Equal(InboxPushOutcome.Sent, result.Outcome);
            }
        }
        Assert.Equal(6, host.Providers.Sends.Count);
    }

    [Fact]
    public void The_title_alone_has_no_body()
    {
        string payload = PushNotificationPayload.Build(
            Push("h") with
            {
                Text = null,
                Link = null,
            },
            PushPlatform.Apple
        );

        Assert.Equal(
            """{"aps":{"alert":{"title":"Perché"},"sound":"default"},"id":"0f8fad5b-d9cb-469f-a165-70867728950e","type":"shop.order.ready"}""",
            payload
        );
    }

    [Fact]
    public void The_phones_come_first()
    {
        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                new ServiceCollection().AddTasselliPushNotifications()
            );
        Assert.Contains(
            "AddTasselliPushPhones",
            error.Message,
            StringComparison.Ordinal
        );
    }

    private static InboxPush Push(string handle) =>
        new("a/1", handle, Id, "shop.order.ready", "Perché")
        {
            Text = "È pronto",
            Link = "/orders/1",
        };

    // A process whose app also has a web part.
    private static IPushHandleSender Browsers(PhoneHost host) =>
        host.Build(extra: services =>
                services.Configure<PushOptions>(options =>
                    WebApp.Add(host.Providers, options)
                )
            )
            .GetRequiredService<IPushHandleSender>();

    private static async Task<InboxPushResult> SendAsync(
        PhoneHost host,
        string handle,
        Func<InboxPush, InboxPush>? change = null,
        IPushHandleSender? sender = null
    )
    {
        await using ServiceProvider provider = Provider(sender ?? host.Sender);
        InboxPush push = Push(handle) with
        {
            ExpiresAt = host.Clock.Now.AddMinutes(30),
        };
        return await provider
            .GetRequiredService<IInboxPushSender>()
            .SendAsync(change?.Invoke(push) ?? push, default);
    }

    private static async Task<InboxPushResult> RemoveAsync(
        PhoneHost host,
        string handle,
        IPushHandleSender? sender = null
    )
    {
        await using ServiceProvider provider = Provider(sender ?? host.Sender);
        return await provider
            .GetRequiredService<IInboxPushSender>()
            .RemoveAsync(
                new("a/1", handle, Id, "shop.order.ready")
                {
                    ExpiresAt = host.Clock.Now.AddDays(1),
                },
                default
            );
    }

    private static ServiceProvider Provider(IPushHandleSender sender)
    {
        var services = new ServiceCollection();
        services.AddSingleton(sender);
        services.AddTasselliPushNotifications();
        return services.BuildServiceProvider();
    }
}
