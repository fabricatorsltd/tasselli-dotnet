using System.Diagnostics;
using Tasselli.Authentication;
using static Tasselli.Integrations.Tests.RealtimeHost;

namespace Tasselli.Integrations.Tests;

// The connection, session check and session end spans over a real hub: a
// connection registers, the periodic check authenticates it again, a
// logout aborts it, and no tag carries a session, subject, token or
// connection key.
[Collection(FlowSpanCollection.Name)]
public sealed class FlowSpanTests
{
    // One connection fills one slice of the sweep: the empty ones make no
    // check and still take their share of the interval.
    [Fact]
    public async Task ASweepWithEmptySlicesChecksOncePerInterval()
    {
        using var spans = new FlowSpans();
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            configure: options =>
                options.ReauthenticationInterval = TimeSpan.FromSeconds(1)
        );
        Session session = await host.LoginAsync(data.Subject);
        await using Watch watch = await host.ConnectAsync(session);
        long started = Stopwatch.GetTimestamp();
        while (spans.Named("tasselli.realtime.session_check").Length < 3)
        {
            Assert.True(
                Stopwatch.GetElapsedTime(started) < TimeSpan.FromSeconds(20)
            );
            await Task.Delay(50);
        }
        // Three checks are in three sweeps, so a whole one is between them.
        Assert.True(
            Stopwatch.GetElapsedTime(started) >= TimeSpan.FromSeconds(0.9)
        );
        await StayOpenAsync(watch);
    }

    [Fact]
    public async Task ConnectCheckAndEndSpansCarryOutcomesOnly()
    {
        using var spans = new FlowSpans();
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            configure: options =>
                options.ReauthenticationInterval = TimeSpan.FromSeconds(1)
        );
        Session session = await host.LoginAsync(data.Subject);
        await using Watch watch = await host.ConnectAsync(session);

        for (
            int wait = 0;
            wait < 100
                && spans.Named("tasselli.realtime.session_check").Length == 0;
            wait++
        )
        {
            await Task.Delay(100);
        }
        await host.UseAsync<InteractiveSessionService>(sessions =>
            sessions.LogoutAsync(session.Grant.RefreshToken, session.Client)
        );
        await watch.ClosesAsync();

        spans.AssertSpans(
            "tasselli.realtime.connect",
            1,
            ("tasselli.realtime.registration", "admitted"),
            ("tasselli.realtime.outcome", "admitted")
        );
        Assert.NotEmpty(spans.Named("tasselli.realtime.session_check"));
        Assert.All(spans.Named("tasselli.realtime.session_check"), span =>
            Assert.Equal("live", spans.Tag(span, "tasselli.realtime.outcome"))
        );
        Assert.Contains(spans.Named("tasselli.realtime.session_end"), span =>
            spans.Tag(span, "tasselli.realtime.aborted") == "1"
            && spans.Tag(span, "tasselli.realtime.raised") == "False"
        );
        spans.AssertClean([
            session.AccessToken,
            session.Grant.RefreshToken,
            session.Grant.Binding,
            session.Grant.Session.Id.ToString("D"),
            session.Grant.Session.Id.ToString("N"),
            .. FlowSpans.Forms(data.Subject.UserId),
        ]);
    }
}
