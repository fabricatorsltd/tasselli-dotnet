using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Mailing;

// Answers for the mailboxes connected by consent and sends every other request
// to the source registered before.
internal sealed class MailboxTokenSource(
    MailboxTokenCache cache,
    IServiceProvider services
) : IMailAccessTokenSource, IRefusedTokenSource, ITokenSourceInFront
{
    public static readonly object HostSource = new();

    public IMailAccessTokenSource? Behind =>
        services.GetKeyedService<IMailAccessTokenSource>(HostSource);

    public Task<MailAccessToken> GetAsync(
        MailConnection connection,
        MailTokenAudience audience,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (Audience(connection) == audience)
        {
            return cache.GetAsync(connection, cancellationToken);
        }
        return Behind is { } host
            ? host.GetAsync(connection, audience, cancellationToken)
            : throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
    }

    public Task<bool?> AllowsLargeMessagesAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (Audience(connection) is not null)
        {
            return cache.AllowsLargeMessagesAsync(
                connection,
                cancellationToken
            );
        }
        return Behind is { } host
            ? host.AllowsLargeMessagesAsync(connection, cancellationToken)
            : Task.FromResult<bool?>(null);
    }

    public Task<bool?> AllowsAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (Audience(connection) is not null)
        {
            return cache.AllowsAsync(connection, capability, cancellationToken);
        }
        return Behind is { } host
            ? host.AllowsAsync(connection, capability, cancellationToken)
            : Task.FromResult<bool?>(null);
    }

    public void Invalidate(MailAccessToken token)
    {
        cache.Invalidate(token);
        // A token does not say who issued it; a source ignores the others'.
        (Behind as IRefusedTokenSource)?.Invalidate(token);
    }

    // Null for a connection that is not one of these.
    internal static MailTokenAudience? Audience(MailConnection connection) =>
        connection.Authentication != MailAuthentication.DelegatedOAuth
            ? null
            : connection.Provider switch
            {
                MailProvider.MicrosoftGraph => MailTokenAudience.MicrosoftGraph,
                MailProvider.Gmail => MailTokenAudience.Gmail,
                _ => null,
            };
}

// The access tokens of consented mailboxes on this node. It reads the grant
// only to ask for a new token, so a consent that ended elsewhere goes on here
// until the cached one expires; the authority of the host still decides at
// every send.
internal sealed class MailboxTokenCache
{
    private readonly IServiceScopeFactory _scopes;
    private readonly TimeProvider _clock;
    private readonly MailboxTokenOptions _options;
    private readonly ConnectionTokenCache _tokens;

    public MailboxTokenCache(
        IServiceScopeFactory scopes,
        IOptions<MailboxTokenOptions> options,
        TimeProvider clock
    )
    {
        _scopes = scopes;
        _clock = clock;
        _options = options.Value;
        _tokens = new(
            (connection, _) =>
                InScopeAsync(
                    (services, deadline) =>
                        RequestAsync(services, connection, deadline),
                    CancellationToken.None
                ),
            clock,
            _options.MaximumConnections,
            _options.RefreshBeforeExpiry
        );
    }

    public override string ToString() => "[mailbox token cache]";

    // A token of Microsoft can open every shared mailbox the person has rights
    // on, also when this consent did not ask for it, so the connection has to
    // name the mailbox of the consent. Asked of a kept token too: a host can
    // change the mailbox and forget to raise the revision.
    internal async Task<MailAccessToken> GetAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        MailAccessToken token = await _tokens.GetAsync(
            connection,
            cancellationToken
        );
        return
            token.ConsentedMailbox is not { } consented
            || string.Equals(
                consented,
                connection.MailboxId,
                StringComparison.OrdinalIgnoreCase
            )
            ? token
            : throw NotConfigured();
    }

    internal void Invalidate(MailAccessToken token) =>
        _tokens.Invalidate(token);

    // Also from an ended grant: waiting does not make a mail smaller.
    internal Task<bool?> AllowsLargeMessagesAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    ) =>
        InScopeAsync(
            async (services, deadline) =>
                (
                    await FindAsync(services, connection, deadline)
                )?.LargeMessages,
            cancellationToken
        );

    internal Task<bool?> AllowsAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    ) =>
        InScopeAsync<bool?>(
            async (services, deadline) =>
                await FindAsync(services, connection, deadline) is { } grant
                    ? MailboxCapabilities.Cover(grant.Capabilities, capability)
                    : null,
            cancellationToken
        );

    private async Task<MailAccessToken> RequestAsync(
        IServiceProvider services,
        MailConnection connection,
        CancellationToken deadline
    )
    {
        MailboxGrant grant = await FindAsync(services, connection, deadline)
            ?? throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
        if (grant.EndedAt is { } endedAt)
        {
            throw Ended(endedAt);
        }
        MailboxRenewal renewal;
        try
        {
            renewal = await services
                .GetRequiredService<IMailboxGrantRenewal>()
                .RenewAsync(grant, deadline);
        }
        catch (MailSubmissionException error)
            when (error.Failure == MailFailure.AuthenticationRequired)
        {
            // The same failure as for a grant that had ended before, so the
            // delivery log reads one reason for the whole wait.
            throw await FindAsync(services, connection, deadline) switch
            {
                { EndedAt: { } at } => Ended(at),
                null => new MailSubmissionException(
                    MailFailure.AuthenticationRequired
                ),
                // Connected again in the meantime.
                _ => new MailSubmissionException(MailFailure.Unavailable),
            };
        }
        // A grant of one provider on a connection of the other: its token must
        // not reach the wrong one.
        return renewal.Audience == MailboxTokenSource.Audience(connection)
            ? new(
                connection.Id,
                connection.DatabaseIndex,
                connection.Revision,
                renewal.Audience,
                renewal.ExpiresAt,
                renewal.RevealAccessToken()
            )
            {
                Consented = renewal.Capabilities,
                ConsentedMailbox = renewal.MailboxId,
            }
            : throw NotConfigured();
    }

    private static MailSubmissionException NotConfigured() =>
        new(MailFailure.InvalidConfiguration)
        {
            Diagnostics = new(MailTransportCause.Configuration),
        };

    private MailSubmissionException Ended(DateTimeOffset endedAt) =>
        new(MailFailure.AuthenticationRequired)
        {
            // Another node may have a clock ahead of this one: zero still
            // holds nothing.
            Hold =
                _options.HoldQueuedMail > TimeSpan.Zero
                && _clock.GetUtcNow() - endedAt < _options.HoldQueuedMail,
        };

    private static async Task<MailboxGrant?> FindAsync(
        IServiceProvider services,
        MailConnection connection,
        CancellationToken deadline
    )
    {
        MailboxGrant? grant;
        try
        {
            grant = await services
                .GetRequiredService<IMailboxGrantStore>()
                .FindAsync(connection.Id, connection.DatabaseIndex, deadline);
        }
        catch (Exception error)
        {
            // Never the store's own error: it could claim an unknown outcome.
            throw NotRead(error);
        }
        return
            grant is null
            || grant.IsFor(connection.Id, connection.DatabaseIndex)
                && grant.IsValid()
            ? grant
            : throw NotRead();
    }

    private static MailSubmissionException NotRead(Exception? error = null) =>
        new(MailFailure.Unavailable)
        {
            Diagnostics = new(MailTransportCause.Configuration),
            HostErrorType = error?.GetType().Name,
        };

    // One scope and one deadline for everything, away from the context of the
    // caller. A port that ignores the deadline is left behind.
    private async Task<T> InScopeAsync<T>(
        Func<IServiceProvider, CancellationToken, Task<T>> work,
        CancellationToken cancellationToken
    )
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        deadline.CancelAfter(_options.TimeoutMilliseconds);
        CancellationToken token = deadline.Token;
        Task<T> running = Detached.Run(async () =>
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            return await work(scope.ServiceProvider, token);
        });
        Detached.Observe(running);
        try
        {
            return await running.WaitAsync(token);
        }
        catch (Exception error) when (error is not MailSubmissionException)
        {
            // Nothing was sent; the outbox reads any other error as unknown.
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(
                    token.IsCancellationRequested
                        ? MailTransportCause.Timeout
                        : MailTransportCause.Configuration
                ),
                HostErrorType = error.GetType().Name,
            };
        }
    }
}
