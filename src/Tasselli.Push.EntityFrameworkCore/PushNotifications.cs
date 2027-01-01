using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Notifications;

namespace Tasselli.Push.EntityFrameworkCore;

/// <summary>Connects the notifications of Tasselli to the phones and browsers behind handles.</summary>
public static class PushNotificationRegistration
{
    /// <summary>
    /// Registers the IInboxPushSender of the notification dispatcher over
    /// IPushHandleSender: the device reference that the IInboxPushDevices of
    /// the host answers is a handle. It needs AddTasselliPushPhones first.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliPushNotifications(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            !services.Any(item => item.ServiceType == typeof(IPushHandleSender))
        )
        {
            throw new InvalidOperationException(
                "AddTasselliPushNotifications needs AddTasselliPushPhones registered first."
            );
        }
        services.TryAddSingleton<IInboxPushSender, PushNotificationSender>();
        return services;
    }
}

internal sealed class PushNotificationSender(IPushHandleSender handles)
    : IInboxPushSender
{
    public async Task<InboxPushResult> SendAsync(
        InboxPush push,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(push);
        PushHandleResult result = await handles.SendAsync(
            new()
            {
                Handle = push.Device,
                ExpiresAt = push.ExpiresAt,
                Content = phone =>
                    new()
                    {
                        Payload = PushNotificationPayload.Build(
                            push,
                            phone.Platform
                        ),
                        // Google keeps four collapse keys for a phone that is
                        // off and drops the messages of the others, so there the
                        // app replaces by the id in the data.
                        CollapseId =
                            phone.Platform == PushPlatform.Google
                                ? null
                                : push.CollapseId,
                    },
            },
            cancellationToken
        );
        return new(Outcome(result.Outcome), result.RetryAfter);
    }

    public async Task<InboxPushResult> RemoveAsync(
        InboxPushRemoval removal,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(removal);
        bool isBrowser = false;
        PushHandleResult result = await handles.SendAsync(
            new()
            {
                Handle = removal.Device,
                ExpiresAt = removal.ExpiresAt,
                IsUncounted = true,
                Content = phone =>
                {
                    // A push that shows nothing can cost a browser its
                    // subscription.
                    isBrowser = phone.Platform == PushPlatform.Web;
                    return isBrowser
                        ? null
                        : new()
                        {
                            Kind = PushKind.Background,
                            Payload = PushNotificationPayload.BuildRemoval(
                                removal,
                                phone.Platform
                            ),
                            CollapseId =
                                phone.Platform == PushPlatform.Google
                                    ? null
                                    : removal.CollapseId,
                        };
                },
            },
            cancellationToken
        );
        return isBrowser
            ? new(InboxPushOutcome.Refused)
            : new(Outcome(result.Outcome), result.RetryAfter);
    }

    private static InboxPushOutcome Outcome(PushHandleOutcome outcome) =>
        outcome switch
        {
            PushHandleOutcome.Sent => InboxPushOutcome.Sent,
            // Only this handle never works again. A phone that is gone or
            // asleep keeps its handles and wakes with a new target, so the
            // host must not forget them; once the phone is removed, they are
            // unknown.
            PushHandleOutcome.UnknownHandle => InboxPushOutcome.Gone,
            PushHandleOutcome.Gone
            or PushHandleOutcome.Asleep
            or PushHandleOutcome.Rejected => InboxPushOutcome.Refused,
            // Limited, Failed, and Stopped, after which the phone has another
            // platform. The dispatcher drops what has Expired.
            _ => InboxPushOutcome.Retry,
        };
}

// The JSON of a push within what each platform takes.
internal static class PushNotificationPayload
{
    private const string Cut = "...";

    // The default encoder writes every letter that is not ASCII as six bytes.
    private static readonly JsonSerializerOptions Json = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static int MaximumBytes(PushPlatform platform) =>
        platform switch
        {
            PushPlatform.Apple or PushPlatform.Google => 4096,
            // One record of 4096 bytes, less what the encryption adds.
            PushPlatform.Web => 3993,
            _ => throw new ArgumentOutOfRangeException(nameof(platform)),
        };

    // The text is cut first. A link is whole or left out: half of one leads
    // nowhere. The title, at most 160 characters, always fits after that, and
    // so does the id.
    public static string Build(InboxPush push, PushPlatform platform)
    {
        string? link = push.Link;
        if (!Fits(Write(push, platform, null, link), platform))
        {
            link = null;
        }
        string? text = string.IsNullOrEmpty(push.Text) ? null : push.Text;
        string whole = Write(push, platform, text, link);
        if (text is null || Fits(whole, platform))
        {
            return whole;
        }
        int[] starts = StringInfo.ParseCombiningCharacters(text);
        int low = 0;
        int high = starts.Length - 1;
        while (low < high)
        {
            int middle = (low + high + 1) / 2;
            string cut = text[..starts[middle]] + Cut;
            if (Fits(Write(push, platform, cut, link), platform))
            {
                low = middle;
            }
            else
            {
                high = middle - 1;
            }
        }
        return Write(
            push,
            platform,
            low == 0 ? null : text[..starts[low]].TrimEnd() + Cut,
            link
        );
    }

    // No title and no body: an app that does not know "remove" has nothing to
    // show. The type is at most 64 characters, so it always fits.
    public static string BuildRemoval(
        InboxPushRemoval removal,
        PushPlatform platform
    )
    {
        var payload = new JsonObject();
        if (platform == PushPlatform.Apple)
        {
            payload["aps"] = new JsonObject { ["content-available"] = 1 };
        }
        payload["remove"] = removal.NotificationId.ToString("D");
        payload["type"] = removal.Type;
        return payload.ToJsonString(Json);
    }

    private static bool Fits(string payload, PushPlatform platform) =>
        Encoding.UTF8.GetByteCount(payload) <= MaximumBytes(platform);

    private static string Write(
        InboxPush push,
        PushPlatform platform,
        string? text,
        string? link
    )
    {
        var payload = new JsonObject();
        if (platform == PushPlatform.Apple)
        {
            var alert = new JsonObject { ["title"] = push.Title };
            if (text is not null)
            {
                alert["body"] = text;
            }
            var aps = new JsonObject
            {
                ["alert"] = alert,
                ["sound"] = "default",
            };
            if (push.Urgent)
            {
                aps["interruption-level"] = "time-sensitive";
            }
            payload["aps"] = aps;
        }
        else
        {
            // Data, which the app or the service worker shows itself.
            payload["title"] = push.Title;
            if (text is not null)
            {
                payload["body"] = text;
            }
            if (push.Urgent)
            {
                payload["urgent"] = "true";
            }
        }
        payload["id"] = push.NotificationId.ToString("D");
        payload["type"] = push.Type;
        if (link is not null)
        {
            payload["link"] = link;
        }
        return payload.ToJsonString(Json);
    }
}
