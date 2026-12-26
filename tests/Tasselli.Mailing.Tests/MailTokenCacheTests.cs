using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailTokenCacheTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARepeatedFailureHoldsTheMailAsTheFirst(bool hold)
    {
        int requests = 0;
        var clock = new ManualClock();
        var cache = new MailTokenCache<string>(
            _ =>
            {
                requests++;
                return Task.FromException<string>(
                    new MailSubmissionException(
                        MailFailure.Unavailable,
                        TimeSpan.FromMinutes(1)
                    )
                    {
                        Hold = hold,
                    }
                );
            },
            _ => clock.Now.AddHours(1),
            clock,
            TimeSpan.FromMinutes(5)
        );
        for (int tries = 0; tries < 2; tries++)
        {
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    cache.GetAsync()
                );
            Assert.Equal(hold, error.Hold);
            clock.Advance(TimeSpan.FromSeconds(10));
        }
        Assert.Equal(1, requests);
    }
}
