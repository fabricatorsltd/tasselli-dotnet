using System.Security.Cryptography;
using Microsoft.Extensions.Options;

namespace Tasselli.Push;

// Checks the options at start. No message quotes a value, which could be a key
// put in the wrong field.
internal sealed class PushOptionsValidator : IValidateOptions<PushOptions>
{
    public ValidateOptionsResult Validate(string? name, PushOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        List<string> failures = [];
        if (options.Apps.Count == 0)
        {
            failures.Add("Push needs at least one app in Apps.");
        }
        foreach ((string app, PushAppOptions? settings) in options.Apps)
        {
            if (
                string.IsNullOrWhiteSpace(app)
                || settings is not ({ Apple: not null } or { Google: not null })
            )
            {
                failures.Add(
                    "A push app has a name and an Apple or a Google part."
                );
                continue;
            }
            if (settings.Apple is { } apple)
            {
                Check(app, apple, failures);
            }
            if (settings.Google is { } google)
            {
                Check(app, google, failures);
            }
        }
        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    private static void Check(
        string app,
        ApplePushOptions apple,
        List<string> failures
    )
    {
        string prefix = $"Push app '{app}': Apple";
        if (!IsAppleId(apple.TeamId))
        {
            failures.Add($"{prefix}.TeamId has 10 letters and digits.");
        }
        if (
            apple.BundleId is not { Length: > 0 and <= 155 }
            || !apple.BundleId.All(letter =>
                char.IsAsciiLetterOrDigit(letter) || letter is '.' or '-'
            )
        )
        {
            failures.Add(
                $"{prefix}.BundleId has letters, digits, dots and hyphens."
            );
        }
        if (apple.Production is null && apple.Development is null)
        {
            failures.Add($"{prefix} needs a Production or a Development key.");
        }
        Check($"{prefix}.Production", apple.Production, failures);
        Check($"{prefix}.Development", apple.Development, failures);
    }

    private static void Check(
        string prefix,
        ApplePushKey? key,
        List<string> failures
    )
    {
        if (key is null)
        {
            return;
        }
        if (!IsAppleId(key.KeyId))
        {
            failures.Add($"{prefix}.KeyId has 10 letters and digits.");
        }
        using ECDsa? signer = PushKeys.Apple(key.PrivateKeyPem);
        if (signer is null)
        {
            failures.Add(
                $"{prefix}.PrivateKeyPem is not the text of a .p8 key, a P-256 private key in PEM."
            );
        }
        CheckAddress(prefix, key.Address, failures);
    }

    private static void Check(
        string app,
        GooglePushOptions google,
        List<string> failures
    )
    {
        string prefix = $"Push app '{app}': Google";
        using GoogleAccountKey? account = PushKeys.Google(
            google.ServiceAccountJson
        );
        if (account is null)
        {
            failures.Add(
                $"{prefix}.ServiceAccountJson is not the JSON key of a service account with an RSA key of 2048 bits."
            );
        }
        CheckAddress(prefix, google.Address, failures);
    }

    private static void CheckAddress(
        string prefix,
        Uri? address,
        List<string> failures
    )
    {
        if (
            address is not null
            && !(
                address.IsAbsoluteUri
                && address.Scheme == Uri.UriSchemeHttps
                && address.UserInfo.Length == 0
                && address.AbsolutePath == "/"
                && address.Query.Length == 0
                && address.Fragment.Length == 0
            )
        )
        {
            failures.Add(
                $"{prefix}.Address is an https address without a path, query or user."
            );
        }
    }

    private static bool IsAppleId(string? value) =>
        value is { Length: 10 } && value.All(char.IsAsciiLetterOrDigit);
}
