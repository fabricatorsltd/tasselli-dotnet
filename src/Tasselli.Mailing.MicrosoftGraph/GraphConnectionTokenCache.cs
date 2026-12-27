using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>Host settings of the app-only Graph tokens of connections.</summary>
public sealed class GraphConnectionTokenOptions
{
    public Uri Authority { get; set; } =
        new("https://login.microsoftonline.com/");
    public bool AllowUnencryptedLoopback { get; set; }

    /// <summary>Connections held in memory, from 1 to 100,000; the least recently used leaves first.</summary>
    public int MaximumConnections { get; set; } = 1000;

    /// <summary>One deadline for opening the credential and requesting the token.</summary>
    public int TimeoutMilliseconds { get; set; } = 10000;

    /// <summary>Refresh this long before expiry; at most half of the token lifetime is used.</summary>
    public TimeSpan RefreshBeforeExpiry { get; set; } = TimeSpan.FromMinutes(5);

    public bool IsValid() =>
        GraphApplicationTokenOptions.IsAuthority(
            Authority,
            AllowUnencryptedLoopback
        )
        && MaximumConnections is >= 1 and <= 100_000
        && TimeoutMilliseconds is >= 1000 and <= 60000
        && RefreshBeforeExpiry >= TimeSpan.FromMinutes(1)
        && RefreshBeforeExpiry <= TimeSpan.FromMinutes(30);
}

/// <summary>
/// The Graph tokens of this node, one for each connection and revision. A
/// higher revision drops the token of the lower one.
/// </summary>
public sealed class GraphConnectionTokenCache : IDisposable
{
    private readonly IServiceScopeFactory _scopes;
    private readonly TimeProvider _clock;
    private readonly GraphConnectionTokenOptions _options;
    private readonly HttpClient _http;
    private readonly ConnectionTokenCache _tokens;
    private bool _disposed;

    internal GraphConnectionTokenCache(
        IServiceScopeFactory scopes,
        IOptions<GraphConnectionTokenOptions> options,
        TimeProvider clock
    )
    {
        _scopes = scopes;
        _clock = clock;
        _options = options.Value;
        _http = new HttpClient(GraphSendMail.Handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromMilliseconds(_options.TimeoutMilliseconds),
        };
        _tokens = new(
            RequestAsync,
            clock,
            _options.MaximumConnections,
            _options.RefreshBeforeExpiry
        );
    }

    /// <summary>
    /// Drops the token of a disconnected mailbox on this node; a request in
    /// progress fails and stores nothing. Other nodes keep theirs until expiry.
    /// </summary>
    public void Forget(short? databaseIndex, string connectionId)
    {
        ArgumentNullException.ThrowIfNull(connectionId);
        _tokens.Forget(databaseIndex, connectionId);
    }

    public void Dispose()
    {
        _disposed = true;
        _http.Dispose();
    }

    public override string ToString() => "[Graph connection token cache]";

    internal Task<MailAccessToken> GetAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    ) => _tokens.GetAsync(connection, cancellationToken);

    /// <summary>Requests a token without the cache; on success the next send asks for a new one too.</summary>
    internal Task CheckAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    ) => _tokens.CheckAsync(connection, cancellationToken);

    /// <summary>Drops the cached token only when it is still the given instance.</summary>
    internal void Invalidate(MailAccessToken token) =>
        _tokens.Invalidate(token);

    private async Task<MailAccessToken> RequestAsync(
        MailConnection connection,
        DateTimeOffset now
    )
    {
        using var deadline = new CancellationTokenSource(
            _options.TimeoutMilliseconds
        );
        using GraphApplicationCredential credential = await OpenAsync(
            connection,
            deadline.Token
        )
            ?? throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
        GraphApplicationTokenOptions options = credential.ToOptions(_options);
        if (!options.IsValid())
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
        GraphApplicationToken token = await GraphTokenRequest.SendAsync(
            _http,
            options,
            _clock,
            now,
            () => _disposed,
            deadline.Token
        );
        return new(
            connection.Id,
            connection.DatabaseIndex,
            connection.Revision,
            MailTokenAudience.MicrosoftGraph,
            token.ExpiresAt,
            token.Reveal()
        );
    }

    private async Task<GraphApplicationCredential?> OpenAsync(
        MailConnection connection,
        CancellationToken deadline
    )
    {
        Task<GraphApplicationCredential?> open = Detached.Run(() =>
            OpenInScopeAsync(connection, deadline)
        );
        try
        {
            return await open.WaitAsync(deadline);
        }
        catch (Exception error)
        {
            // The port may still answer after the deadline.
            _ = open.ContinueWith(
                static late =>
                {
                    if (late.IsCompletedSuccessfully)
                    {
                        late.Result?.Dispose();
                    }
                    else
                    {
                        _ = late.Exception;
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
            // Never the port's own error: it could claim an unknown outcome.
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(
                    deadline.IsCancellationRequested
                        ? MailTransportCause.Timeout
                        : MailTransportCause.Configuration
                ),
                HostErrorType = error.GetType().Name,
            };
        }
    }

    private async Task<GraphApplicationCredential?> OpenInScopeAsync(
        MailConnection connection,
        CancellationToken deadline
    )
    {
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IGraphConnectionCredentials>()
            .OpenAsync(connection, deadline);
    }
}
