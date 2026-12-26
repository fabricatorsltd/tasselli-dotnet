using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

/// <summary>
/// One folder open for one call or one download. It holds the place of the
/// connection until it is disposed, and connects again when a message broke
/// the connection.
/// </summary>
internal sealed class ImapMailbox(
    IDisposable place,
    Func<CancellationToken, Task<ImapSession>> connect,
    string folderId
) : IAsyncDisposable
{
    /// <summary>The new connections one call may need for its messages.</summary>
    public const int MaximumReconnections = 3;

    private ImapSession? _session;

    public ImapSession Session => _session!;

    /// <summary>The UIDVALIDITY of the folder during the whole call.</summary>
    public uint Epoch { get; private set; }

    public int Reconnections { get; private set; }

    /// <summary>A question stayed without an answer, so the message is at fault.</summary>
    public bool GaveUp { get; private set; }

    public async Task OpenAsync(CancellationToken cancellationToken)
    {
        _session = await connect(cancellationToken);
        await _session.OpenFolderAsync(folderId, cancellationToken);
        if (Epoch != 0 && Epoch != _session.Epoch)
        {
            throw new ImapFolderReplacedException();
        }
        Epoch = _session.Epoch;
    }

    /// <summary>
    /// A new connection in place of a broken one. That it opens the folder
    /// shows that the server answers and the message was at fault.
    /// </summary>
    public async Task ReconnectAsync(CancellationToken cancellationToken)
    {
        Reconnections++;
        await _session!.DisposeAsync();
        await OpenAsync(cancellationToken);
    }

    /// <summary>
    /// Asks about one message, as often as attempts says and each time on a
    /// new connection. False when all failed while the server still answers,
    /// or when one passed a limit, which it would do again.
    /// </summary>
    public async Task<(bool Answered, T? Answer)> TryAsync<T>(
        Func<ImapSession, Task<T>> question,
        int attempts,
        CancellationToken cancellationToken
    )
    {
        for (int attempt = 0; attempt < attempts; attempt++)
        {
            try
            {
                return (true, await question(Session));
            }
            catch (MailboxReadException)
                when (!cancellationToken.IsCancellationRequested)
            {
                bool again = !Session.PassedLimit;
                await ReconnectAsync(cancellationToken);
                if (!again)
                {
                    break;
                }
            }
        }
        GaveUp = true;
        return (false, default);
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (_session is not null)
            {
                await _session.DisposeAsync();
            }
        }
        finally
        {
            place.Dispose();
        }
    }
}
