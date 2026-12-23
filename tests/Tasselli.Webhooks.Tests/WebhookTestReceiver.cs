using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Tasselli.Kernel.Net;
using Tasselli.Webhooks;

namespace Tasselli.Integrations.Tests;

// One request a receiver saw.
internal sealed record ReceivedWebhook(
    string Path,
    Dictionary<string, string> Headers,
    byte[] Body
)
{
    public string Text => Encoding.UTF8.GetString(Body);
}

// What a receiver answers; Delay holds the answer back, and so does Hold until
// it completes.
internal sealed record ReceiverAnswer(
    int Status,
    string Body = "",
    TimeSpan? Delay = null,
    string? RetryAfter = null,
    string? Location = null,
    Task? Hold = null
);

// A one-shot HTTP/1.1 server on 127.0.0.1 that answers every connection from
// a script, then closes it.
internal sealed class WebhookTestReceiver : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;

    public Func<ReceivedWebhook, ReceiverAnswer> Answer { get; set; }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public ConcurrentQueue<ReceivedWebhook> Requests { get; } = new();

    public WebhookTestReceiver(Func<ReceivedWebhook, ReceiverAnswer>? answer)
    {
        Answer = answer ?? (_ => new ReceiverAnswer(200));
        _listener.Start();
        _loop = Task.Run(AcceptAsync);
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        try
        {
            _loop.Wait(TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
            // The listener stopped under the accept loop.
        }
        _stop.Dispose();
    }

    private async Task AcceptAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception error)
                when (error
                        is OperationCanceledException
                            or SocketException
                            or ObjectDisposedException
                )
            {
                return;
            }
            _ = Task.Run(() => ServeAsync(client));
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                var head = new List<byte>();
                byte[] one = new byte[1];
                while (
                    !(
                        head.Count >= 4
                        && head[^4] == '\r'
                        && head[^3] == '\n'
                        && head[^2] == '\r'
                        && head[^1] == '\n'
                    )
                )
                {
                    if (await stream.ReadAsync(one, _stop.Token) == 0)
                    {
                        return;
                    }
                    head.Add(one[0]);
                }
                string[] lines = Encoding
                    .ASCII.GetString([.. head])
                    .Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                var headers = new Dictionary<string, string>(
                    StringComparer.OrdinalIgnoreCase
                );
                foreach (string line in lines.Skip(1))
                {
                    int colon = line.IndexOf(':', StringComparison.Ordinal);
                    headers[line[..colon]] = line[(colon + 1)..].Trim();
                }
                int length = headers.TryGetValue(
                    "content-length",
                    out string? text
                )
                    ? int.Parse(
                        text,
                        System.Globalization.CultureInfo.InvariantCulture
                    )
                    : 0;
                byte[] body = new byte[length];
                int read = 0;
                while (read < length)
                {
                    int count = await stream.ReadAsync(
                        body.AsMemory(read),
                        _stop.Token
                    );
                    if (count == 0)
                    {
                        return;
                    }
                    read += count;
                }
                var received = new ReceivedWebhook(
                    lines[0].Split(' ')[1],
                    headers,
                    body
                );
                Requests.Enqueue(received);
                ReceiverAnswer answer = Answer(received);
                if (answer.Delay is { } delay)
                {
                    await Task.Delay(delay, _stop.Token);
                }
                if (answer.Hold is { } hold)
                {
                    await hold.WaitAsync(_stop.Token);
                }
                StringBuilder response = new StringBuilder()
                    .Append(
                        System.Globalization.CultureInfo.InvariantCulture,
                        $"HTTP/1.1 {answer.Status} Answer\r\n"
                    )
                    .Append(
                        System.Globalization.CultureInfo.InvariantCulture,
                        $"Content-Length: {Encoding.UTF8.GetByteCount(answer.Body)}\r\n"
                    )
                    .Append("Connection: close\r\n");
                if (answer.RetryAfter is { } retry)
                {
                    response
                        .Append("Retry-After: ")
                        .Append(retry)
                        .Append("\r\n");
                }
                if (answer.Location is { } location)
                {
                    response
                        .Append("Location: ")
                        .Append(location)
                        .Append("\r\n");
                }
                response.Append("\r\n").Append(answer.Body);
                await stream.WriteAsync(
                    Encoding.UTF8.GetBytes(response.ToString()),
                    _stop.Token
                );
            }
            catch (Exception error)
                when (error
                        is IOException
                            or OperationCanceledException
                            or SocketException
                )
            {
                // The sender went away or the test ended.
            }
        }
    }
}

// The stand-in for DNS and the socket connect of the guarded client, as the
// guarded client's own tests do it: names resolve to the addresses given, and
// the connect goes to the local receiver, so the address rule, the redirect
// rule and the refusals are the real ones.
internal sealed class WebhookTestNetwork(WebhookTestReceiver receiver)
    : IWebhookHttpClientSource,
        IWebhookNameResolver
{
    public static readonly IPAddress PublicAddress = IPAddress.Parse(
        "93.184.216.34"
    );

    public Dictionary<string, IPAddress[]> Names { get; } =
        new(StringComparer.OrdinalIgnoreCase);

    public ConcurrentQueue<IPAddress> Connects { get; } = new();

    public int Resolutions => _resolutions;

    private int _resolutions;

    public Task<IPAddress[]> ResolveAsync(
        string host,
        CancellationToken cancellationToken
    )
    {
        Interlocked.Increment(ref _resolutions);
        return Names.TryGetValue(host, out IPAddress[]? found)
            ? Task.FromResult(found)
            : Task.FromException<IPAddress[]>(
                new SocketException((int)SocketError.HostNotFound)
            );
    }

    public HttpClient Create(GuardedHttpOptions options) =>
        GuardedHttpClientFactory.Create(options, settings =>
            settings with
            {
                Resolve = ResolveAsync,
                // A stalled machine can take longer than one candidate may:
                // the attempt's own timeout is the only limit here.
                ConnectTimeoutPerCandidate = null,
                Connect = async (socket, endpoint, cancellationToken) =>
                {
                    Connects.Enqueue(endpoint.Address);
                    await socket.ConnectAsync(
                        new IPEndPoint(IPAddress.Loopback, receiver.Port),
                        cancellationToken
                    );
                },
            }
        );
}
