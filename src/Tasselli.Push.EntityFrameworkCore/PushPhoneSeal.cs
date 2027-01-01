using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Push.EntityFrameworkCore;

// The ids, handles and hashes, and the targets sealed to the id of their phone.
internal sealed class PushPhoneSeal(
    IBinarySecretProtector protector,
    IOptions<PushPhoneOptions> options
)
{
    public const string Unreadable = "target_unreadable";
    public const string NoKey = "key_unavailable";
    private const int MaximumTarget = 4096;

    // Between the parts of a subscription; no target has it.
    private const char Separator = '\n';

    public static string NewId() =>
        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    public static byte[] Hash(string handle) =>
        SHA256.HashData(Encoding.UTF8.GetBytes(handle));

    public byte[] Seal(string phoneId, PushTarget target) =>
        protector.Protect(
            Scope(phoneId),
            Encoding.ASCII.GetBytes(Text(target)),
            MaximumTarget
        );

    // The failure is a word; nothing of the value or of the exception goes on.
    public (PushTarget? Target, string? Failure) Open(
        string phoneId,
        byte[] sealedTarget,
        PushTargetKind kind,
        ApplePushEnvironment? environment
    )
    {
        try
        {
            byte[] text = protector.Unprotect(
                Scope(phoneId),
                sealedTarget,
                MaximumTarget
            );
            string value = Encoding.ASCII.GetString(text);
            return kind switch
            {
                PushTargetKind.AppleDeviceToken when environment is { } apple =>
                    (PushTarget.ForApple(value, apple), null),
                PushTargetKind.FirebaseToken => (
                    PushTarget.ForFirebaseToken(value),
                    null
                ),
                PushTargetKind.FirebaseInstallationId => (
                    PushTarget.ForFirebaseInstallation(value),
                    null
                ),
                PushTargetKind.WebSubscription
                    when value.Split(Separator)
                        is [var endpoint, var p256dh, var auth] => (
                    PushTarget.ForWeb(endpoint, p256dh, auth),
                    null
                ),
                _ => (null, Unreadable),
            };
        }
        catch (CryptographicException error)
        {
            // A key store that cannot be reached is inside such an error too.
            return (null, DoesNotOpen(error) ? Unreadable : NoKey);
        }
        catch (ArgumentException)
        {
            return (null, Unreadable);
        }
        catch (Exception)
        {
            // A protector reports any other failure as temporary. It gets no
            // token, so a cancellation is a timeout of its own.
            return (null, NoKey);
        }
    }

    private static string Text(PushTarget target) =>
        target.Kind == PushTargetKind.WebSubscription
            ? string.Join(Separator, target.Value, target.P256dh, target.Auth)
            : target.Value;

    private static bool DoesNotOpen(CryptographicException error)
    {
        for (
            Exception? inner = error.InnerException;
            inner is not null;
            inner = inner.InnerException
        )
        {
            if (inner is not (CryptographicException or FormatException))
            {
                return false;
            }
        }
        return true;
    }

    private SecretProtectionScope Scope(string phoneId) =>
        new(options.Value.ProtectionAuthority, ["push-target", phoneId]);
}
