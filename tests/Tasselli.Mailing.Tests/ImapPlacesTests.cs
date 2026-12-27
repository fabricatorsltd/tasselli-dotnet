using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

public sealed class ImapPlacesTests
{
    [Fact]
    public async Task OtherCallsShareBothPlacesAndADownloadTakesOne()
    {
        var places = new ImapConnectionPlaces();
        IDisposable one = await TakeAsync(places, false);
        IDisposable two = await TakeAsync(places, false);
        using var cancelled = new CancellationTokenSource();
        Task<IDisposable> download = places.TakeAsync(
            "c",
            null,
            true,
            cancelled.Token
        );
        Assert.False(download.IsCompleted);
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => download);

        // The one that gave up left nothing taken.
        one.Dispose();
        IDisposable next = await TakeAsync(places, true);
        next.Dispose();
        next.Dispose();
        (await TakeAsync(places, true)).Dispose();
        two.Dispose();
        Assert.Equal(0, places.Count);
    }

    private static Task<IDisposable> TakeAsync(
        ImapConnectionPlaces places,
        bool download
    ) =>
        places
            .TakeAsync("c", null, download, CancellationToken.None)
            .WaitAsync(TimeSpan.FromSeconds(30));
}
