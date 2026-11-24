using System.Collections.Immutable;
using System.Globalization;
using System.Net.Mail;
using Fabricators.Application.Mailing;
using Fabricators.Application.Security.Detection;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.Sinks;

// A validated copy of MailSinkOptions, taken when the sink is registered.
internal sealed record MailSinkSettings(
    ImmutableArray<string> Recipients,
    string Sender,
    string MessageIdDomain,
    int MaxMailsPerHour,
    bool IncludeSourceAddress,
    string Culture
)
{
    public override string ToString() => "[mail sink settings]";

    public static MailSinkSettings From(MailSinkOptions options)
    {
        if (options.Recipients.IsDefaultOrEmpty)
        {
            throw new ArgumentException(
                "A mail sink needs at least one recipient.",
                nameof(options)
            );
        }
        if (!options.Recipients.All(Mailbox))
        {
            throw new ArgumentException(
                "Every mail sink recipient must be a bare mailbox such as ops@example.com.",
                nameof(options)
            );
        }
        if (!Mailbox(options.Sender))
        {
            throw new ArgumentException(
                "The mail sink sender must be a bare mailbox such as alerts@example.com.",
                nameof(options)
            );
        }
        string domain = options.Sender[(options.Sender.IndexOf('@') + 1)..];
        if (
            domain.Length > 180
            || !domain.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-')
        )
        {
            throw new ArgumentException(
                "The mail sink sender domain must be ASCII letters, digits, dots and hyphens.",
                nameof(options)
            );
        }
        if (options.MaxMailsPerHour is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "MaxMailsPerHour is 1 to 1000."
            );
        }
        if (!MailAlertTemplates.IsCulture(options.Culture))
        {
            throw new ArgumentException(
                "The mail sink culture is en or it.",
                nameof(options)
            );
        }
        return new(
            options.Recipients,
            options.Sender,
            domain,
            options.MaxMailsPerHour,
            options.IncludeSourceAddress,
            options.Culture
        );
    }

    private static bool Mailbox(string? value) =>
        value is { Length: > 0 and <= 320 }
        && value.Contains('@', StringComparison.Ordinal)
        && MailAddress.TryCreate(value, out MailAddress? address)
        && address.Address == value;
}

// Sends alerts through the host's IMailTransport, never through the mail
// outbox. Up to MaxMailsPerHour mails go out per UTC hour and node; the rest
// of the hour is held in memory and sent as one digest when the hour ends (or
// when the next alert of a later hour arrives). A held alert is reported
// delivered; the signal row stays durable, the digest text does not survive a
// crash. Drill alerts are sent at once and never count against the limit.
internal sealed class MailAlertSink : ISecurityAlertSink, IDisposable
{
    private const int MaxDigestEntries = 100;
    private static readonly TimeSpan DigestRetry = TimeSpan.FromMinutes(5);

    private readonly MailSinkSettings _settings;
    private readonly IServiceScopeFactory _scopes;
    private readonly TimeProvider _time;
    private readonly Lock _gate = new();
    private readonly List<Held> _held = [];
    private long _window = long.MinValue;
    private int _sent;
    private int _overflow;
    private bool _armed;
    private ITimer? _timer;
    private bool _disposed;

    public MailAlertSink(
        string name,
        MailSinkSettings settings,
        IServiceScopeFactory scopes,
        TimeProvider time
    )
    {
        Name = name;
        _settings = settings;
        _scopes = scopes;
        _time = time;
    }

    public string Name { get; }

    public async Task DeliverAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (alert.Drill)
        {
            await SendAlertAsync(alert, cancellationToken);
            return;
        }
        await FlushEndedHourAsync(cancellationToken);
        if (TryAdmit(alert, out long window))
        {
            try
            {
                await SendAlertAsync(alert, cancellationToken);
            }
            catch
            {
                Release(window);
                throw;
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _timer?.Dispose();
            _timer = null;
        }
    }

    // Sends the held alerts as one digest. The timer calls it at the end of
    // the hour; a failed send keeps them and tries again.
    internal async Task FlushDigestAsync(CancellationToken cancellationToken)
    {
        Held[] items;
        int overflow;
        lock (_gate)
        {
            _armed = false;
            if (_held.Count == 0 && _overflow == 0)
            {
                return;
            }
            items = [.. _held];
            overflow = _overflow;
            _held.Clear();
            _overflow = 0;
        }
        try
        {
            await SendDigestAsync(items, overflow, cancellationToken);
        }
        catch
        {
            lock (_gate)
            {
                _held.InsertRange(0, items);
                _overflow += overflow;
                Trim();
                Arm(DigestRetry);
            }
            throw;
        }
    }

    private bool TryAdmit(SecurityAlert alert, out long window)
    {
        DateTimeOffset now = _time.GetUtcNow();
        lock (_gate)
        {
            window = now.UtcTicks / TimeSpan.TicksPerHour;
            if (window != _window)
            {
                _window = window;
                _sent = 0;
            }
            if (_sent < _settings.MaxMailsPerHour)
            {
                _sent++;
                return true;
            }
            _held.Add(new Held(alert, _settings.IncludeSourceAddress));
            Trim();
            Arm(
                new DateTimeOffset(
                    (window + 1) * TimeSpan.TicksPerHour,
                    TimeSpan.Zero
                ) - now
            );
            return false;
        }
    }

    private void Release(long window)
    {
        lock (_gate)
        {
            if (_window == window && _sent > 0)
            {
                _sent--;
            }
        }
    }

    // Held alerts of an hour that has ended are sent before the next alert.
    // A failure is left to the timer; it must not fail the alert at hand.
    private async Task FlushEndedHourAsync(CancellationToken cancellationToken)
    {
        long current = _time.GetUtcNow().UtcTicks / TimeSpan.TicksPerHour;
        bool ended;
        lock (_gate)
        {
            ended = (_held.Count > 0 || _overflow > 0) && _window < current;
        }
        if (!ended)
        {
            return;
        }
        try
        {
            await FlushDigestAsync(cancellationToken);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            // Retried by the timer armed in FlushDigestAsync.
        }
    }

    // Caller holds the gate.
    private void Trim()
    {
        if (_held.Count > MaxDigestEntries)
        {
            _overflow += _held.Count - MaxDigestEntries;
            _held.RemoveRange(MaxDigestEntries, _held.Count - MaxDigestEntries);
        }
    }

    // Caller holds the gate.
    private void Arm(TimeSpan due)
    {
        if (_disposed || _armed)
        {
            return;
        }
        _armed = true;
        TimeSpan wait =
            due < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : due;
        if (_timer is null)
        {
            _timer = _time.CreateTimer(
                _ => _ = FlushFromTimerAsync(),
                null,
                wait,
                Timeout.InfiniteTimeSpan
            );
        }
        else
        {
            _timer.Change(wait, Timeout.InfiniteTimeSpan);
        }
    }

    private async Task FlushFromTimerAsync()
    {
        try
        {
            await FlushDigestAsync(CancellationToken.None);
        }
        catch (Exception)
        {
            // FlushDigestAsync kept the alerts and armed the retry.
        }
    }

    private Task SendAlertAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    )
    {
        Dictionary<string, string> values = new()
        {
            ["severity"] = alert.Severity.ToString(),
            ["rule"] = Text(alert.Rule, 128),
            ["firstSeen"] = Instant(alert.FirstSeenAt),
            ["lastSeen"] = Instant(alert.LastSeenAt),
            ["count"] = alert.Count.ToString(CultureInfo.InvariantCulture),
            ["placement"] = Text(alert.PlacementKey, 128),
            ["source"] = _settings.IncludeSourceAddress
                ? Text(alert.SourceAddress, 128)
                : "",
            ["detail"] = Text(alert.Detail, 500),
            ["drillRun"] = alert.Drill
                ? (alert.DrillRunId?.ToString("D") ?? "-")
                : "",
        };
        (string subject, string body) = MailAlertTemplates.Render(
            alert.Update ? "update" : "alert",
            _settings.Culture,
            values
        );
        return SubmitAsync(
            alert.Drill ? "[DRILL] " + subject : subject,
            body,
            cancellationToken
        );
    }

    private Task SendDigestAsync(
        Held[] items,
        int overflow,
        CancellationToken cancellationToken
    )
    {
        int total = items.Length + overflow;
        string lines = string.Join(
            '\n',
            items.Select(item =>
                string.Join(
                    ' ',
                    new[]
                    {
                        "[" + item.Alert.Severity + "]",
                        Text(item.Alert.Rule, 128),
                        "x"
                            + item.Alert.Count.ToString(
                                CultureInfo.InvariantCulture
                            ),
                        Instant(item.Alert.FirstSeenAt),
                        Text(item.Alert.PlacementKey, 128),
                        item.IncludeSource
                            ? Text(item.Alert.SourceAddress, 128)
                            : "",
                    }.Where(part => part.Length > 0)
                )
            )
        );
        (string subject, string body) = MailAlertTemplates.Render(
            "digest",
            _settings.Culture,
            new Dictionary<string, string>
            {
                ["total"] = total.ToString(CultureInfo.InvariantCulture),
                ["lines"] = lines,
                ["more"] =
                    overflow > 0
                        ? "+" + overflow.ToString(CultureInfo.InvariantCulture)
                        : "",
            }
        );
        return SubmitAsync(subject, body, cancellationToken);
    }

    private async Task SubmitAsync(
        string subject,
        string body,
        CancellationToken cancellationToken
    )
    {
        OutgoingMail mail = new(
            Guid.NewGuid().ToString("N") + "@" + _settings.MessageIdDomain,
            _settings.Sender,
            _settings.Recipients,
            Text(subject, 200),
            body
        );
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        IMailTransport transport =
            scope.ServiceProvider.GetService<IMailTransport>()
            ?? throw new InvalidOperationException(
                "The mail alert sink needs an IMailTransport; register one of AddFabricatorsMail, AddFoundationGraphSystemMail or AddFoundationGoogleSystemMail."
            );
        try
        {
            await transport.SubmitAsync(mail, cancellationToken);
        }
        catch (MailSubmissionException error)
            when (error.Failure
                    is MailFailure.Unavailable
                        or MailFailure.Throttled
                        or MailFailure.UnknownOutcome
            )
        {
            throw new AlertDeliveryRetryException(
                error.RetryAfter,
                error.StatusCode
            );
        }
    }

    // Control characters become spaces so a value cannot add a header or a
    // line to the mail; the length is bounded.
    private static string Text(string? value, int max)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "";
        }
        string bounded = value.Length > max ? value[..max] : value;
        return string.Create(bounded.Length, bounded, static (span, source) =>
        {
            for (int i = 0; i < source.Length; i++)
            {
                span[i] = char.IsControl(source[i]) ? ' ' : source[i];
            }
        });
    }

    private static string Instant(DateTimeOffset value) =>
        value.UtcDateTime.ToString(
            "yyyy-MM-dd HH:mm 'UTC'",
            CultureInfo.InvariantCulture
        );

    private readonly record struct Held(
        SecurityAlert Alert,
        bool IncludeSource
    );
}
