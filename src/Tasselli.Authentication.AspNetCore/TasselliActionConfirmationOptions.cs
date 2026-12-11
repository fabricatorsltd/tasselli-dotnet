using Microsoft.AspNetCore.Http;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Limits, lifetimes and headers of AddTasselliActionConfirmation. Values out of bounds fail at start.</summary>
public sealed class TasselliActionConfirmationOptions
{
    /// <summary>Header that carries the action ticket (1 to 64 characters of [A-Za-z0-9-]).</summary>
    public string TicketHeader { get; set; } = "X-Tasselli-Action-Ticket";

    /// <summary>Header that carries the operation key (1 to 64 characters of [A-Za-z0-9-]); its value follows the Kit pattern of 16 to 128 characters of [A-Za-z0-9_-].</summary>
    public string OperationKeyHeader { get; set; } = "Idempotency-Key";

    /// <summary>How long a challenge stays open, 1 to 15 minutes.</summary>
    public TimeSpan ChallengeLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>How long a ticket stays usable, 30 seconds to 10 minutes and at most StepUpMaximumAge.</summary>
    public TimeSpan TicketLifetime { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Phrase mismatches a challenge allows before it locks, 1 to 10.</summary>
    public int MaximumAttempts { get; set; } = 5;

    /// <summary>Challenges per subject and action in one ChallengeWindow, 1 to 200.</summary>
    public int ChallengesPerWindow { get; set; } = 20;

    /// <summary>The window ChallengesPerWindow counts in, 1 minute to 1 day.</summary>
    public TimeSpan ChallengeWindow { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>How long a subject waits after a lock, 1 minute to 1 day.</summary>
    public TimeSpan Cooldown { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Targets one request may name, 1 to 100.</summary>
    public int MaximumBatchSize { get; set; } = 100;

    /// <summary>Size of the canonical request payload in bytes, 1 KB to 64 KB.</summary>
    public int MaximumPayloadBytes { get; set; } = 16 * 1024;

    /// <summary>How long a finished challenge or ticket row is kept before the sweep removes it, 1 hour to 30 days.</summary>
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(1);

    /// <summary>Writes a denial (error, status); null writes the Tasselli ResultEnvelope.</summary>
    public Func<HttpContext, Error, int, Task>? WriteDenial { get; set; }

    /// <summary>Whether every value is in bounds. TicketLifetime against StepUpMaximumAge is checked at start by AddTasselliActionConfirmation.</summary>
    public bool IsValid() =>
        ValidHeader(TicketHeader)
        && ValidHeader(OperationKeyHeader)
        && !string.Equals(
            TicketHeader,
            OperationKeyHeader,
            StringComparison.OrdinalIgnoreCase
        )
        && !string.Equals(
            TicketHeader,
            TasselliActionConfirmation.ExpectedHeader,
            StringComparison.OrdinalIgnoreCase
        )
        && !string.Equals(
            OperationKeyHeader,
            TasselliActionConfirmation.ExpectedHeader,
            StringComparison.OrdinalIgnoreCase
        )
        && ChallengeLifetime >= TimeSpan.FromMinutes(1)
        && ChallengeLifetime <= TimeSpan.FromMinutes(15)
        && TicketLifetime >= TimeSpan.FromSeconds(30)
        && TicketLifetime <= TimeSpan.FromMinutes(10)
        && MaximumAttempts is >= 1 and <= 10
        && ChallengesPerWindow is >= 1 and <= 200
        && ChallengeWindow >= TimeSpan.FromMinutes(1)
        && ChallengeWindow <= TimeSpan.FromDays(1)
        && Cooldown >= TimeSpan.FromMinutes(1)
        && Cooldown <= TimeSpan.FromDays(1)
        && MaximumBatchSize is >= 1 and <= 100
        && MaximumPayloadBytes is >= 1024 and <= 64 * 1024
        && Retention >= TimeSpan.FromHours(1)
        && Retention <= TimeSpan.FromDays(30);

    private static bool ValidHeader(string value) =>
        !string.IsNullOrEmpty(value)
        && value.Length <= 64
        && value.All(item => char.IsAsciiLetterOrDigit(item) || item == '-');
}
