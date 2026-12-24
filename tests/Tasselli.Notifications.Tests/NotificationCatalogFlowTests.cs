using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Localization;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;

namespace Tasselli.Integrations.Tests;

// A read of the packaged texts is shared by the publications that follow, so
// it does not run in the frame of the database of the first one.
public sealed class NotificationCatalogFlowTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task TheSharedReadOfThePackagedTextsLeavesTheFrameOfItsCaller()
    {
        var router = new FakeTenantRouter(0, 1);
        var source = new FrameSource(router);
        var cache = new NotificationCatalogCache(
            source,
            Options.Create(new NotificationOptions()),
            TimeProvider.System,
            NullLogger<NotificationCatalogCache>.Instance
        );

        short? seen = -1;
        await router.RunAsync(
            new(1),
            async (_, cancellationToken) =>
            {
                await cache.ReadAsync(
                    SecurityNotificationTypes.AppId,
                    null,
                    "en",
                    cancellationToken
                );
                seen = await source.Frame.Task.WaitAsync(
                    Guard,
                    cancellationToken
                );
                return true;
            },
            default
        );

        Assert.Null(seen);
    }

    private sealed class FrameSource(FakeTenantRouter router)
        : ITranslationCatalogSource
    {
        public TaskCompletionSource<short?> Frame { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<TranslationCatalogSnapshot?> ReadAsync(
            TranslationCatalogScope scope,
            string locale,
            CancellationToken cancellationToken
        )
        {
            Frame.TrySetResult(router.Current);
            return Task.FromResult<TranslationCatalogSnapshot?>(null);
        }
    }
}
