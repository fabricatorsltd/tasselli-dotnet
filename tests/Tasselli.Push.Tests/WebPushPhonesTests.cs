using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Integrations.Tests;
using Tasselli.Push.EntityFrameworkCore;

namespace Tasselli.Push.Tests;

public sealed class WebPushPhonesTests
{
    [Fact]
    public Task A_browser_lives_behind_a_handle_like_a_phone() =>
        LifeAsync(false);

    [PostgresFact]
    [Trait("Category", "Postgres")]
    public Task A_browser_lives_behind_a_handle_like_a_phone_on_the_server() =>
        LifeAsync(true);

    [Fact]
    public async Task A_sealed_target_that_is_no_subscription_does_not_open()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        IPushHandleSender sender = Sender(host);
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        await host.WithAsync(context =>
            context
                .Set<PushPhoneRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(set =>
                    set.SetProperty(row => row.Platform, PushPlatform.Web)
                        .SetProperty(
                            row => row.TargetKind,
                            PushTargetKind.WebSubscription
                        )
                )
        );

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Failed, "target_unreadable"),
            await sender.SendAsync(host.Request(handle))
        );
        Assert.Empty(host.Providers.Sends);
    }

    private static async Task LifeAsync(bool server)
    {
        await using PhoneHost host = await PhoneHost.StartAsync(server);
        IPushHandleSender sender = Sender(host);
        // The longest endpoint fits in the column too.
        using var browser = new Browser(length: 2048);
        (string id, string handle, string tag) = await host.PhoneAsync(
            browser.Target
        );

        PushPhoneRecord stored = (await host.FindAsync(id))!;
        Assert.Equal(
            (PushPlatform.Web, PushTargetKind.WebSubscription, null),
            (stored.Platform, stored.TargetKind, stored.Environment)
        );
        string row = Encoding.Latin1.GetString(stored.SealedTarget);
        Assert.All([browser.Secret, browser.P256dh, browser.Auth], secret =>
            Assert.DoesNotContain(secret, row, StringComparison.Ordinal)
        );

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Sent),
            await sender.SendAsync(host.Request(handle))
        );
        Received push = Assert.Single(host.Providers.Sends);
        Assert.Equal(new Uri(browser.Endpoint).AbsolutePath, push.Path);
        Assert.Equal($$"""{"t":"{{tag}}"}""", browser.Decrypt(push.Bytes));

        host.Providers.OnSend = (_, _) => Task.FromResult(new Answer(403));
        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Failed, "vapid_refused"),
            await sender.SendAsync(host.Request(handle))
        );
        Assert.Null((await host.FindAsync(id))!.DeadSinceUtcTicks);

        host.Providers.OnSend = (_, _) => Task.FromResult(new Answer(410));
        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Gone, "not_subscribed"),
            await sender.SendAsync(host.Request(handle))
        );
        Assert.NotNull((await host.FindAsync(id))!.DeadSinceUtcTicks);
        Assert.Equal(
            PushHandleOutcome.Asleep,
            (await sender.SendAsync(host.Request(handle))).Outcome
        );

        // The browser subscribed again.
        host.Providers.OnSend = (_, _) => Task.FromResult(new Answer(201));
        using var again = new Browser(WebApp.OtherHost);
        Assert.True(
            await host.WithAsync(context =>
                host.Phones.ReplaceTargetAsync(context, id, again.Target)
            )
        );
        Assert.Equal(
            PushHandleOutcome.Sent,
            (await sender.SendAsync(host.Request(handle))).Outcome
        );
        Assert.Equal(
            $$"""{"t":"{{tag}}"}""",
            again.Decrypt(host.Providers.Sends[^1].Bytes)
        );
        Assert.Equal(PushPlatform.Web, (await host.FindAsync(id))!.Platform);
    }

    // A process whose app also has a web part.
    private static IPushHandleSender Sender(PhoneHost host) =>
        host.Build(extra: services =>
                services.Configure<PushOptions>(options =>
                    WebApp.Add(host.Providers, options)
                )
            )
            .GetRequiredService<IPushHandleSender>();
}
