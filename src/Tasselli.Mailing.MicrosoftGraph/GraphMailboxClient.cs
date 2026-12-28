using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>
/// Sends the GET requests of the reader under the configured root and reads
/// their JSON within its limits.
/// </summary>
internal sealed class GraphMailboxClient : IDisposable
{
    public const int MaximumJsonBytes = 8 * 1024 * 1024;

    // Deeper than any answer of the fields that are asked for.
    private const int MaximumDepth = 32;

    private readonly Uri _root;
    private readonly HttpClient _http;

    public GraphMailboxClient(IOptions<GraphMailboxReaderOptions> options)
    {
        _root = options.Value.ServiceRoot;
        // The caller of the reader owns the times, also those of a download.
        _http = new HttpClient(options.Value.Handler, disposeHandler: false)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
    }

    public async Task<HttpResponseMessage> GetAsync(
        string path,
        string bearer,
        int? pageSize,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            new Uri(_root, path)
        );
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            bearer
        );
        // Ids that stay the same when a message moves.
        request.Headers.Add(
            "Prefer",
            pageSize is { } size
                ? $"IdType=\"ImmutableId\", odata.maxpagesize={size}"
                : "IdType=\"ImmutableId\""
        );
        return await _http.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken
        );
    }

    /// <summary>
    /// The object of an answer; null when it is too large, broken or not an
    /// object. A lost connection throws instead.
    /// </summary>
    public static async Task<JsonDocument?> ReadJsonAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        await using Stream body = await response.Content.ReadAsStreamAsync(
            cancellationToken
        );
        using var answer = new MemoryStream();
        byte[] chunk = new byte[81920];
        int read;
        // Counted as they arrive: a declared length proves nothing.
        while ((read = await body.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (answer.Length + read > MaximumJsonBytes)
            {
                return null;
            }
            await answer.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
        }
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(
                answer.ToArray(),
                new JsonDocumentOptions { MaxDepth = MaximumDepth }
            );
        }
        catch (JsonException)
        {
            return null;
        }
        if (document.RootElement.ValueKind == JsonValueKind.Object)
        {
            return document;
        }
        document.Dispose();
        return null;
    }

    public void Dispose()
    {
        _http.Dispose();
    }
}
