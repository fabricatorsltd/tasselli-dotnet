using System.Diagnostics.CodeAnalysis;
using System.Threading.Channels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

/// <summary>What became of one wake-up of a phone.</summary>
public enum WakeOutcome
{
    /// <summary>Handed over; nobody knows yet whether it arrives.</summary>
    Sent = 0,

    /// <summary>The handle is not valid any more: it is removed from the device key, and the app has to send a new one.</summary>
    Forget = 1,

    /// <summary>The phone cannot be reached now; its handle is kept.</summary>
    Asleep = 2,

    /// <summary>Refused for too many wake-ups; not tried again.</summary>
    Limited = 3,

    /// <summary>Not handed over: tried once more after a second, as after an exception or no answer in 3 seconds.</summary>
    Failed = 4,
}

/// <summary>
/// Tells a phone that a device key approval waits for it. The message carries
/// nothing about the request: the app then asks the host for it. Without one
/// of the host, AddTasselliApprovalPush calls the relay of
/// ApprovalPushOptions.Relay. It runs outside the request that began the
/// approval, in a scope of its own.
/// </summary>
public interface IApprovalWaker
{
    /// <summary>Wakes the phone behind the handle.</summary>
    /// <param name="handle">What the app stored on its device key, 43 base64url characters. A secret: whoever has it can wake the phone, so never log it.</param>
    /// <param name="expiresIn">How long the approval can still be answered, in whole seconds, 10 at least. A later wake-up is worse than none.</param>
    /// <param name="cancellationToken">Cancelled after 3 seconds and when the host stops.</param>
    ValueTask<WakeOutcome> WakeAsync(
        string handle,
        TimeSpan expiresIn,
        CancellationToken cancellationToken
    );
}

/// <summary>The wake-up of the app when a device key approval waits for it, registered with AddTasselliApprovalPush.</summary>
public sealed class ApprovalPushOptions
{
    internal const string WakeKey = "device-key-approval.wake.subject";

    /// <summary>The https origin of the relay that wakes the phones, such as https://relay.example.com. There is no default. Not used, and not needed, with an IApprovalWaker of the host.</summary>
    public string? Relay { get; set; }

    /// <summary>Approvals per subject that wake a phone (key device-key-approval.wake.subject), 5 an hour by default. Past it the approval has no wake-up and its QR code works.</summary>
    public AttemptLimit WakeLimit { get; set; } = new(TimeSpan.FromHours(1), 5);

    /// <summary>How long no approval of a person wakes a phone after they said that one was not theirs, up to 24 hours, 1 hour by default; zero for no pause.</summary>
    public TimeSpan PauseAfterReport { get; set; } = TimeSpan.FromHours(1);

    public bool IsValid() =>
        (Relay is null || DeviceKeyApprovalMessage.ValidOrigin(Relay))
        && PasswordCredentialOptions.ValidLimit(WakeLimit)
        && PauseAfterReport >= TimeSpan.Zero
        && PauseAfterReport <= TimeSpan.FromHours(24);
}

// One phone to wake for one approval.
internal sealed record ApprovalWake(
    AuthenticationSubject Subject,
    string Handle,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[approval wake]";
}

// The wake-ups that wait for the hosted service, in this process only: a lost
// one costs a tap in the app. Registered by AddTasselliApprovalPush.
internal sealed class ApprovalWakeQueue
{
    internal const int Capacity = 1000;

    // Wait mode, so that TryWrite answers false when it is full.
    private readonly Channel<ApprovalWake> _channel =
        Channel.CreateBounded<ApprovalWake>(
            new BoundedChannelOptions(Capacity)
            {
                FullMode = BoundedChannelFullMode.Wait,
            }
        );

    internal bool TryAdd(ApprovalWake wake)
    {
        bool added = _channel.Writer.TryWrite(wake);
        if (!added)
        {
            DeviceKeyApprovalTelemetry.Woken(
                DeviceKeyApprovalTelemetry.Dropped
            );
        }
        return added;
    }

    internal bool TryTake([NotNullWhen(true)] out ApprovalWake? wake) =>
        _channel.Reader.TryRead(out wake);

    internal IAsyncEnumerable<ApprovalWake> ReadAllAsync(
        CancellationToken cancellationToken
    ) => _channel.Reader.ReadAllAsync(cancellationToken);
}

// What the service reads of the push registration; null without it, where no
// begin wakes anyone and no handle is taken.
internal sealed record ApprovalPushSupport(
    ApprovalPushOptions Options,
    ApprovalWakeQueue Queue
)
{
    // IInteractiveSessionStore.FindLiveSessionsAsync of the host; without a
    // session store no session is live and nobody is woken.
    internal Func<
        AuthenticationSubject,
        IReadOnlyCollection<Guid>,
        DateTimeOffset,
        CancellationToken,
        Task<IReadOnlyList<Guid>>
    >? FindLive { get; init; }

    internal static ApprovalPushSupport? From(IServiceProvider services) =>
        services.GetService<ApprovalWakeQueue>() is { } queue
            ? new(
                services
                    .GetRequiredService<IOptions<ApprovalPushOptions>>()
                    .Value,
                queue
            )
            {
                FindLive = services.GetService<IInteractiveSessionStore>()
                    is { } sessions
                    ? sessions.FindLiveSessionsAsync
                    : null,
            }
            : null;
}
