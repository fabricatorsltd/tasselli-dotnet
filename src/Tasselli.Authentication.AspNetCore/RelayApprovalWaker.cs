using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Net;

namespace Tasselli.Authentication.AspNetCore;

// The waker of a host without one of its own: POST /v1/wake at the relay with
// the handle and the seconds left. The address comes from the options alone,
// so a phone cannot make the host call elsewhere, and the client refuses every
// address that is not public, follows no redirect and sends no trace.
internal sealed class RelayApprovalWaker : IApprovalWaker, IDisposable
{
    private readonly ApprovalPushOptions _options;
    private readonly Lazy<HttpClient> _client;

    public RelayApprovalWaker(IOptions<ApprovalPushOptions> options)
        : this(options, GuardedHttpClientFactory.Create) { }

    internal RelayApprovalWaker(
        IOptions<ApprovalPushOptions> options,
        Func<GuardedHttpOptions, HttpClient> create
    )
    {
        _options = options.Value;
        // Not for a host with a waker of its own, which has no relay.
        _client = new(() => create(Guard(Address)));
    }

    private Uri Address =>
        new(
            _options.Relay
                ?? throw new InvalidOperationException(
                    "The approval push has no relay."
                )
        );

    public async ValueTask<WakeOutcome> WakeAsync(
        string handle,
        TimeSpan expiresIn,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(Address, "/v1/wake")
        )
        {
            Content = JsonContent.Create(
                new { handle, expiresIn = (int)expiresIn.TotalSeconds }
            ),
        };
        using HttpResponseMessage response = await _client.Value.SendAsync(
            request,
            cancellationToken
        );
        return response.StatusCode switch
        {
            HttpStatusCode.Accepted => WakeOutcome.Sent,
            HttpStatusCode.TooManyRequests => WakeOutcome.Limited,
            // The code too: a wrong address also answers 404, and must not
            // cost every phone its handle.
            HttpStatusCode.NotFound
                when await SaysAsync(
                    response,
                    "Relay.UnknownHandle",
                    cancellationToken
                ) => WakeOutcome.Forget,
            HttpStatusCode.Conflict
                when await SaysAsync(
                    response,
                    "Relay.Asleep",
                    cancellationToken
                ) => WakeOutcome.Asleep,
            _ => throw new HttpRequestException(
                "The relay did not take the wake-up.",
                null,
                response.StatusCode
            ),
        };
    }

    public void Dispose()
    {
        if (_client.IsValueCreated)
        {
            _client.Value.Dispose();
        }
    }

    private static GuardedHttpOptions Guard(Uri relay) =>
        new()
        {
            AllowedPorts = ImmutableArray.Create(relay.Port),
            Timeout = TimeSpan.FromSeconds(3),
            MaximumResponseBytes = 4096,
            SuppressActivityHeaders = true,
        };

    private static async Task<bool> SaysAsync(
        HttpResponseMessage response,
        string code,
        CancellationToken cancellationToken
    )
    {
        try
        {
            using var body = JsonDocument.Parse(
                await response.Content.ReadAsByteArrayAsync(cancellationToken)
            );
            return body.RootElement.ValueKind == JsonValueKind.Object
                && body.RootElement.TryGetProperty("code", out JsonElement said)
                && said.ValueKind == JsonValueKind.String
                && said.GetString() == code;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
