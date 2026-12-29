namespace Tasselli.Calendars;

/// <summary>Host settings of the access tokens of calendars connected by consent.</summary>
public sealed class CalendarTokenOptions
{
    /// <summary>Connections held in memory, from 1 to 100,000; the least recently used leaves first.</summary>
    public int MaximumConnections { get; set; } = 1000;

    /// <summary>One deadline for reading the consent, renewing it and storing the result, from 1,000 to 60,000.</summary>
    public int TimeoutMilliseconds { get; set; } = 10000;

    /// <summary>Refresh this long before expiry; at most half of the token lifetime is used.</summary>
    public TimeSpan RefreshBeforeExpiry { get; set; } = TimeSpan.FromMinutes(5);

    public bool IsValid() =>
        MaximumConnections is >= 1 and <= 100_000
        && TimeoutMilliseconds is >= 1000 and <= 60000
        && RefreshBeforeExpiry >= TimeSpan.FromMinutes(1)
        && RefreshBeforeExpiry <= TimeSpan.FromMinutes(30);
}
