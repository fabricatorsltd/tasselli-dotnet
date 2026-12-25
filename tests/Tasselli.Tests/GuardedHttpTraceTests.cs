using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using Tasselli.Kernel.Net;
using Xunit;

namespace Tasselli.Tests;

/// <summary>The trace headers, the client span and the metrics of a guarded request, with and without SuppressActivityHeaders.</summary>
public sealed class GuardedHttpTraceTests
{
    [Fact]
    public async Task The_trace_headers_and_the_client_span_are_there_by_default()
    {
        Seen seen = await SendAsync(new GuardedHttpOptions());

        Assert.Contains(seen.TraceId, seen.Headers["traceparent"]);
        Assert.Contains(seen.Headers, header =>
            header.Value.Contains("private-value")
        );
        Assert.Equal(["System.Net.Http.HttpRequestOut"], seen.Spans);
        Assert.Equal(1, seen.Measurements);
    }

    [Fact]
    public async Task With_the_option_only_the_metric_is_left()
    {
        Seen seen = await SendAsync(
            new GuardedHttpOptions { SuppressActivityHeaders = true }
        );

        Assert.Equal(["Host"], seen.Headers.Keys);
        Assert.Empty(seen.Spans);
        Assert.Equal(1, seen.Measurements);
    }

    [Fact]
    public async Task With_the_option_a_header_of_the_request_is_still_sent()
    {
        const string own =
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

        Seen seen = await SendAsync(
            new GuardedHttpOptions { SuppressActivityHeaders = true },
            request => request.Headers.Add("traceparent", own)
        );

        Assert.Equal(own, seen.Headers["traceparent"]);
        Assert.Equal(2, seen.Headers.Count);
    }

    // One request with a recorded activity and baggage around it. The
    // listeners hear the whole process, so the spans are those of its trace
    // and the measurements those of its port.
    private static async Task<Seen> SendAsync(
        GuardedHttpOptions options,
        Action<HttpRequestMessage>? change = null
    )
    {
        using var server = new GuardedHttpClientTests.LocalServer(_ =>
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        );
        var spans = new ConcurrentQueue<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = _ => true,
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = spans.Enqueue,
        };
        ActivitySource.AddActivityListener(listener);
        int measurements = 0;
        using var meters = new MeterListener
        {
            InstrumentPublished = (instrument, self) =>
            {
                if (instrument.Name == "http.client.request.duration")
                {
                    self.EnableMeasurementEvents(instrument);
                }
            },
        };
        meters.SetMeasurementEventCallback<double>(
            (_, _, tags, _) =>
            {
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag.Key == "server.port" && tag.Value is int port)
                    {
                        if (port == server.Port)
                        {
                            Interlocked.Increment(ref measurements);
                        }
                    }
                }
            }
        );
        meters.Start();
        options.RequireHttps = false;
        options.AllowedPorts = [];
        options.ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(30);
        options.Timeout = TimeSpan.FromSeconds(120);
        using HttpClient client = GuardedHttpTestClient.Create(
            options,
            server.Port,
            new Dictionary<string, IPAddress[]>
            {
                ["service.example.test"] = [IPAddress.Parse("93.184.216.34")],
            }
        );
        using var source = new ActivitySource("Tasselli.Tests.GuardedTrace");
        using Activity? parent = source.StartActivity("host-request");
        Assert.NotNull(parent);
        parent.AddBaggage("tenant", "private-value");

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            server.Uri("/")
        );
        change?.Invoke(request);
        using (HttpResponseMessage response = await client.SendAsync(request))
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        return new Seen(
            parent.TraceId.ToHexString(),
            Assert
                .Single(server.Heads)
                .Split("\r\n")
                .Skip(1)
                .Select(line => line.Split(": ", 2))
                .ToDictionary(
                    parts => parts[0],
                    parts => parts[1],
                    StringComparer.OrdinalIgnoreCase
                ),
            [
                .. spans
                    .Where(span =>
                        span.TraceId == parent.TraceId
                        && span.Source.Name == "System.Net.Http"
                    )
                    .Select(span => span.OperationName),
            ],
            Volatile.Read(ref measurements)
        );
    }

    private sealed record Seen(
        string TraceId,
        Dictionary<string, string> Headers,
        string[] Spans,
        int Measurements
    );
}
