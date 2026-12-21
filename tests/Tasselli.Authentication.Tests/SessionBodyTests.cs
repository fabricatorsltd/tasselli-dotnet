using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The body reader of the session routes: the cap counts the bytes read, not
// the declared length, and nothing it read stays in memory.
public sealed partial class SessionHttpTests
{
    // 401: the body was read whole and its token refused.
    [Theory]
    [InlineData(null, 0, 401)]
    [InlineData(null, 8192, 401)]
    [InlineData(null, 8193, 400)]
    [InlineData(0L, 0, 401)]
    [InlineData(10L, 0, 401)]
    [InlineData(10L, 8192, 401)]
    [InlineData(10L, 8193, 400)]
    [InlineData(10L, 20000, 400)]
    [InlineData(8192L, 0, 401)]
    [InlineData(8192L, 8192, 401)]
    [InlineData(8192L, 8193, 400)]
    [InlineData(long.MaxValue, 0, 401)]
    [InlineData(long.MaxValue, 8192, 401)]
    [InlineData(long.MaxValue, 8193, 400)]
    public async Task TheBodyCapHoldsWhateverLengthIsDeclaredAndNothingStays(
        long? declared,
        int size,
        int status
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        string binding = await host.NativeContextAsync("ios");
        string json =
            "{\"refreshToken\":\""
            + AuthenticationRules.Token()
            + "\",\"requestId\":\""
            + InteractiveSessionService.NewRequestId()
            + "\"}";
        using var body = new WatchedBody(
            Encoding.UTF8.GetBytes(json.PadRight(size))
        );

        HttpContext answer = await host
            .App.GetTestServer()
            .SendAsync(http =>
            {
                http.Request.Method = "POST";
                http.Request.Scheme = "https";
                http.Request.Host = new("example.test");
                http.Request.Path = "/auth/session/native/refresh";
                http.Request.ContentType = "application/json";
                http.Request.ContentLength = declared;
                http.Request.Headers[SessionHttpTransport.BindingHeader] =
                    binding;
                http.Request.Body = body;
            });

        Assert.Equal(status, answer.Response.StatusCode);
        Assert.NotEmpty(body.Filled);
        Assert.All(body.Filled, part =>
            Assert.Equal(-1, part.Span.IndexOfAnyExcept((byte)0))
        );
    }

    // Keeps the caller's own buffers, to read them after the request, and
    // answers in small parts as a socket does.
    private sealed class WatchedBody(byte[] content) : MemoryStream(content)
    {
        public List<ReadOnlyMemory<byte>> Filled { get; } = [];

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            int read = Read(buffer.Span[..Math.Min(buffer.Length, 1000)]);
            Filled.Add(buffer[..read]);
            return ValueTask.FromResult(read);
        }
    }
}
