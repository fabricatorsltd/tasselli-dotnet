using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

/// <summary>What reads or writes at one provider.</summary>
internal interface ICalendarProviderPort
{
    CalendarProvider Provider { get; }
}

/// <summary>
/// The way of every call, to read and to write: the authority of the host, the
/// token of the consent, one renewal of a refused token, the time limit, the
/// metrics, and errors that carry nothing of the call.
/// </summary>
internal sealed class CalendarCalls<TProvider>(
    ICalendarConnectionAuthority authority,
    IEnumerable<TProvider> providers,
    TimeProvider clock,
    ICalendarTokenSource? tokens
)
    where TProvider : class, ICalendarProviderPort
{
    private readonly Dictionary<CalendarProvider, TProvider> _providers =
        providers.ToDictionary(provider => provider.Provider);

    private readonly ICalendarTokenSource _tokens = tokens
        ?? new NoCalendarTokenSource();

    /// <summary>How long one call may take, all its requests included.</summary>
    public TimeSpan Limit { get; } = TimeSpan.FromSeconds(60);

    /// <param name="connectionId">The connection.</param>
    /// <param name="databaseIndex">Its database.</param>
    /// <param name="capability">What the authority has to allow and the consent to cover.</param>
    /// <param name="require">Throws when the connection does not allow the call; it runs before a token is asked for.</param>
    /// <param name="call">The call itself, with the token of the limit.</param>
    /// <param name="cancellationToken">The one of the caller.</param>
    public async Task<T> RunAsync<T>(
        string connectionId,
        short? databaseIndex,
        CalendarCapability capability,
        Action<CalendarConnection>? require,
        Func<CalendarCall<TProvider>, CancellationToken, Task<T>> call,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        CalendarProvider? provider = null;
        using var deadline = new CancellationTokenSource(Limit, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            deadline.Token
        );
        try
        {
            CalendarConnection? connection = await authority.ResolveAsync(
                connectionId,
                databaseIndex,
                capability,
                linked.Token
            );
            if (
                connection is null
                || connection.Id != connectionId
                || connection.DatabaseIndex != databaseIndex
                || (connection.Capabilities & capability) != capability
            )
            {
                throw new CalendarException(CalendarFailure.AccessDenied);
            }
            provider = connection.Provider;
            CalendarTelemetry.Called(connection.Provider, capability);
            require?.Invoke(connection);
            if (
                !_providers.TryGetValue(
                    connection.Provider,
                    out TProvider? registered
                )
            )
            {
                // The host did not register the package of this provider.
                throw new CalendarException(
                    CalendarFailure.InvalidConfiguration
                );
            }
            return await call(
                new(connection, capability, registered, _tokens),
                linked.Token
            );
        }
        catch (Exception) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception error)
        {
            // Another error can name an address or a calendar, so none of it
            // goes on.
            CalendarException failure =
                error as CalendarException
                ?? new CalendarException(CalendarFailure.Unavailable);
            if (provider is { } known)
            {
                CalendarTelemetry.Failed(known, capability, failure.Failure);
            }
            if (ReferenceEquals(error, failure))
            {
                throw;
            }
            throw failure;
        }
    }
}

/// <summary>One call on a connection that the authority allowed.</summary>
internal sealed class CalendarCall<TProvider>(
    CalendarConnection connection,
    CalendarCapability capability,
    TProvider provider,
    ICalendarTokenSource tokens
)
{
    private bool _refused;

    public CalendarConnection Connection => connection;

    /// <summary>A token whose consent covers the capability, or an exception.</summary>
    public async Task<CalendarAccessToken> AuthorizeAsync(
        CancellationToken cancellationToken
    )
    {
        CalendarAccessToken token = await tokens.GetAsync(
            connection,
            cancellationToken
        );
        token.RequireFor(connection, capability);
        return token;
    }

    /// <summary>
    /// Asks the provider. A refused token is replaced once in the whole call,
    /// and only what is given here runs again.
    /// </summary>
    public async Task<T> AskAsync<T>(
        Func<TProvider, CalendarAccessToken, CancellationToken, Task<T>> ask,
        CancellationToken cancellationToken
    )
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CalendarAccessToken token = await AuthorizeAsync(cancellationToken);
            try
            {
                return await ask(provider, token, cancellationToken);
            }
            catch (CalendarException error) when (error.StatusCode == 401)
            {
                tokens.Invalidate(token);
                if (_refused)
                {
                    throw new CalendarException(
                        CalendarFailure.AuthenticationRequired,
                        statusCode: 401
                    );
                }
                _refused = true;
            }
        }
    }
}
