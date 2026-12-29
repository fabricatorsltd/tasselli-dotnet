using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.Tests;

/// <summary>What the handler of production does on a real connection.</summary>
public sealed class CalendarHandlerTests
{
    [Fact]
    public async Task NoRedirectIsFollowedAndNoActivityNamesTheCalendar()
    {
        ConcurrentQueue<string> paths = new();
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        await using WebApplication app = builder.Build();
        app.Run(context =>
        {
            paths.Enqueue(context.Request.Path);
            context.Response.Redirect("/elsewhere");
            return Task.CompletedTask;
        });
        await app.StartAsync();
        var root = new Uri(app.Urls.Single());
        ConcurrentQueue<string> traced = new();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "System.Net.Http",
            Sample = (ref _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
                traced.Enqueue(
                    string.Join(
                        ' ',
                        activity.TagObjects.Select(tag => tag.Value)
                    )
                ),
        };
        ActivitySource.AddActivityListener(listener);

        using var rewrite = new Rewrite(root, CalendarHttp.Handler);
        using var http = new CalendarHttp(rewrite, TimeProvider.System);
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                http.GetAsync(
                    new Uri("https://www.googleapis.com/CALENDAR-CANARY"),
                    new(
                        "token",
                        "connection",
                        null,
                        1,
                        CalendarProvider.Google,
                        CalendarCapability.Read
                    ),
                    null,
                    null,
                    CancellationToken.None
                )
        );

        Assert.Equal(CalendarFailure.Rejected, error.Failure);
        Assert.Equal(["/CALENDAR-CANARY"], paths);
        Assert.DoesNotContain(traced, tags =>
            tags.Contains("CANARY", StringComparison.Ordinal)
        );

        // The listener does see a handler that traces.
        using var traces = new SocketsHttpHandler();
        using var client = new HttpClient(traces);
        using HttpResponseMessage seen = await client.GetAsync(
            new Uri(root, "CONTROL-CANARY")
        );
        Assert.Contains(traced, tags =>
            tags.Contains("CONTROL-CANARY", StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData("https://graph.microsoft.com/v1.0/me/calendars")]
    [InlineData("http://www.googleapis.com/calendar/v3/users/me/calendarList")]
    [InlineData("https://evil.example/calendar/v3/users/me/calendarList")]
    public async Task ATokenGoesOnlyToTheHostOfItsProvider(string address)
    {
        using var server = new StubHandler();
        using var http = new CalendarHttp(server, TimeProvider.System);

        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                http.GetAsync(
                    new Uri(address),
                    new(
                        "token",
                        "connection",
                        null,
                        1,
                        CalendarProvider.Google,
                        CalendarCapability.Read
                    ),
                    null,
                    null,
                    CancellationToken.None
                )
        );

        Assert.Equal(CalendarFailure.InvalidConfiguration, error.Failure);
        Assert.Empty(server.Calls);
    }

    [Fact]
    public async Task AChangeGoesOnlyToTheHostOfItsProviderAndOnlyOnce()
    {
        using var server = new GooglePublishingServer
        {
            Before = _ =>
                Task.FromResult<HttpResponseMessage?>(
                    new(HttpStatusCode.TemporaryRedirect)
                    {
                        Headers =
                        {
                            Location = new Uri("https://evil.example/"),
                        },
                    }
                ),
        };
        using var http = new CalendarHttp(server, TimeProvider.System);
        foreach (
            (string address, CalendarFailure failure) in new[]
            {
                (
                    "https://graph.microsoft.com/v1.0/me/calendars",
                    CalendarFailure.InvalidConfiguration
                ),
                (
                    "https://www.googleapis.com/calendar/v3/calendars",
                    CalendarFailure.Rejected
                ),
            }
        )
        {
            CalendarException error =
                await Assert.ThrowsAsync<CalendarException>(() =>
                    http.ApplyAsync(
                        HttpMethod.Post,
                        new Uri(address),
                        new(
                            "token",
                            "connection",
                            null,
                            1,
                            CalendarProvider.Google,
                            CalendarCapability.Publish
                        ),
                        null,
                        new JsonObject { ["summary"] = "CANARY" },
                        null,
                        CancellationToken.None
                    )
                );
            Assert.Equal(failure, error.Failure);
            Assert.DoesNotContain(
                "CANARY",
                error.ToString(),
                StringComparison.Ordinal
            );
        }

        Assert.Single(server.Calls);
    }

    private sealed class Rewrite(Uri root, HttpMessageHandler next)
        : HttpMessageHandler
    {
        // Disposing the invoker leaves the shared handler alone.
        private readonly HttpMessageInvoker _next = new(
            next,
            disposeHandler: false
        );

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            request.RequestUri = new Uri(
                root,
                request.RequestUri!.AbsolutePath
            );
            return await _next.SendAsync(request, cancellationToken);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _next.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
