using Microsoft.EntityFrameworkCore;
using Tasselli.Kernel.Webhooks;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The statements the webhook worker spends on a delivery.
public sealed class WebhookRoundTripTests
{
    [Fact]
    public async Task AFanOutAndASendOpenNoSavepoint()
    {
        var savepoints = new SavepointCounter();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                interceptors: [savepoints]
            );
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        (int fanned, int claimed) = await fixture.PassAsync();

        Assert.Equal(1, fanned);
        Assert.Equal(1, claimed);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
        Assert.Equal(0, savepoints.Created);
    }
}
