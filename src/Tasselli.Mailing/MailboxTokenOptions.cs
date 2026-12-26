namespace Tasselli.Mailing;

/// <summary>Host settings of the access tokens of mailboxes connected by consent.</summary>
public sealed class MailboxTokenOptions
{
    /// <summary>
    /// How long queued mail waits for the person after a consent ended, counted
    /// from its end: 3 days by default, at most 30. Then it fails, and so does
    /// mail queued later. Zero holds nothing.
    /// </summary>
    public TimeSpan HoldQueuedMail { get; set; } = TimeSpan.FromDays(3);

    /// <summary>Connections held in memory, from 1 to 100,000; the least recently used leaves first.</summary>
    public int MaximumConnections { get; set; } = 1000;

    /// <summary>One deadline for reading the consent, renewing it and storing the result, from 1,000 to 60,000.</summary>
    public int TimeoutMilliseconds { get; set; } = 10000;

    /// <summary>Refresh this long before expiry; at most half of the token lifetime is used.</summary>
    public TimeSpan RefreshBeforeExpiry { get; set; } = TimeSpan.FromMinutes(5);

    public bool IsValid() =>
        HoldQueuedMail >= TimeSpan.Zero
        && HoldQueuedMail <= TimeSpan.FromDays(30)
        && MaximumConnections is >= 1 and <= 100_000
        && TimeoutMilliseconds is >= 1000 and <= 60000
        && RefreshBeforeExpiry >= TimeSpan.FromMinutes(1)
        && RefreshBeforeExpiry <= TimeSpan.FromMinutes(30);
}
