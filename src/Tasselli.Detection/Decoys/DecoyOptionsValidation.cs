using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Security.Cryptography;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Detection.Crypto;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Decoys;

// The decoy gates. Check runs at registration and again on start (options
// only); StartAsync runs the gates that need the host's other
// registrations, before the registry is loaded. Every message starts with
// its error code when one exists.
internal static class DecoyOptionsValidation
{
    public const int CrackableDraws = 100;
    public const int CrackableRequired = 10;

    // Public mail providers a TenantDomain decoy never uses, beside the
    // product's own IsPublicMailDomain.
    public static readonly FrozenSet<string> PublicMailDomains = new[]
    {
        "126.com",
        "163.com",
        "aim.com",
        "alice.it",
        "aol.com",
        "att.net",
        "btinternet.com",
        "comcast.net",
        "fastmail.com",
        "free.fr",
        "freenet.de",
        "gmail.com",
        "gmx.at",
        "gmx.ch",
        "gmx.com",
        "gmx.de",
        "gmx.net",
        "googlemail.com",
        "hey.com",
        "hotmail.co.uk",
        "hotmail.com",
        "hotmail.de",
        "hotmail.fr",
        "hotmail.it",
        "icloud.com",
        "inbox.com",
        "interia.pl",
        "laposte.net",
        "libero.it",
        "live.com",
        "live.it",
        "mac.com",
        "mail.com",
        "mail.ru",
        "me.com",
        "msn.com",
        "naver.com",
        "o2.pl",
        "orange.fr",
        "outlook.com",
        "outlook.it",
        "pm.me",
        "proton.me",
        "protonmail.com",
        "qq.com",
        "rediffmail.com",
        "seznam.cz",
        "sky.com",
        "t-online.de",
        "tin.it",
        "tiscali.it",
        "tuta.io",
        "tutanota.com",
        "verizon.net",
        "virgilio.it",
        "wanadoo.fr",
        "web.de",
        "wp.pl",
        "yahoo.co.uk",
        "yahoo.com",
        "yahoo.de",
        "yahoo.fr",
        "yahoo.it",
        "yandex.com",
        "yandex.ru",
        "ymail.com",
        "zoho.com",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    // Null when the options pass every check that needs nothing else.
    public static string? Check(DecoyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!LongEnough(options.Key))
        {
            return DetectionErrors.KeyMissing;
        }
        if (
            !options.RetiredKeys.IsDefault
            && options.RetiredKeys.Any(key => !LongEnough(key))
        )
        {
            return DetectionErrors.KeyMissing
                + ": every DecoyOptions.RetiredKeys value needs at least "
                + DecoyOptions.MinimumKeyBytes
                + " bytes.";
        }
        if (Recipients(options) is { } recipients)
        {
            return recipients;
        }
        if (!ValidActorKey(options.ProvisioningActorKey))
        {
            return "Invalid decoy options: ProvisioningActorKey must be the product's existing system actor key, 1 to 128 ASCII letters, digits, '.', '_', ':' or '-'.";
        }
        if (options.EnrollSecondFactor)
        {
            return "Invalid decoy options: EnrollSecondFactor is reserved; it only matters when a verified decoy password answers AccountBlocked, which 0.28 does not ship. Leave it false.";
        }
        if (!Enum.IsDefined(options.DomainMode))
        {
            return "Invalid decoy options: DomainMode.";
        }
        if (
            (
                options.Crackable
                || options.DomainMode == DecoyDomainMode.TenantDomain
            ) && !options.AllNodesConfirmed
        )
        {
            return DetectionErrors.NodesNotConfirmed
                + ": Crackable and TenantDomain need DecoyOptions.AllNodesConfirmed, set once every node runs a version that knows decoys.";
        }
        if (options.MaxPerPlacement is < 1 or > 64)
        {
            return "Invalid decoy options: MaxPerPlacement must be 1 to 64.";
        }
        if (options.MaxGlobalExclusion is < 1 or > 1500)
        {
            return "Invalid decoy options: MaxGlobalExclusion must be 1 to 1,500.";
        }
        if (
            options.RefreshInterval < TimeSpan.FromSeconds(1)
            || options.RefreshInterval > TimeSpan.FromHours(1)
        )
        {
            return "Invalid decoy options: RefreshInterval must be 1 second to 1 hour.";
        }
        if (
            options.ProvisionSpread < TimeSpan.Zero
            || options.ProvisionSpread > TimeSpan.FromDays(365)
        )
        {
            return "Invalid decoy options: ProvisionSpread must be 0 to 365 days.";
        }
        return null;
    }

    // The gates that need the host's other registrations. Run on start,
    // before the registry loads, so a host that cannot serve decoys never
    // reaches its first login.
    public static async Task StartAsync(
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        IServiceProviderIsService registered =
            services.GetRequiredService<IServiceProviderIsService>();
        foreach (
            (Type port, string name) in new[]
            {
                (typeof(IDecoyAccountWriter), "an IDecoyAccountWriter"),
                (typeof(IDecoyPersonaSource), "an IDecoyPersonaSource"),
                (typeof(ISecuritySignalWriter), "AddFoundationSecurityAlerts"),
                (typeof(PasswordCredentialService), "AddFoundationPasswords"),
                (typeof(PasswordPolicyChecker), "AddFoundationPasswords"),
            }
        )
        {
            if (!registered.IsService(port))
            {
                throw new InvalidOperationException(
                    "Decoys need " + name + "."
                );
            }
        }
        if (
            string.IsNullOrWhiteSpace(
                services
                    .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                    .Value.Authority
            )
        )
        {
            throw new InvalidOperationException(
                "Decoys need StrongAuthenticationOptions.Authority: decoy subjects carry it."
            );
        }
        FoundationIdentityOptions identity = services
            .GetRequiredService<IOptions<FoundationIdentityOptions>>()
            .Value;
        if (
            (identity.LoginMethods & LoginMethods.EmailLink) != 0
            && identity.EmailLink.MinimumDuration <= TimeSpan.Zero
        )
        {
            throw new InvalidOperationException(
                DetectionErrors.PaddingRequired
                    + ": email link login needs a non-zero EmailLink.MinimumDuration, which covers the skipped intent and mail of a decoy."
            );
        }
        PasswordCredentialOptions passwords = services
            .GetRequiredService<IOptions<PasswordCredentialOptions>>()
            .Value;
        if (
            passwords.ResetEnabled
            && passwords.ResetMinimumDuration <= TimeSpan.Zero
        )
        {
            throw new InvalidOperationException(
                DetectionErrors.PaddingRequired
                    + ": password reset needs a non-zero ResetMinimumDuration, which covers the skipped intent and mail of a decoy."
            );
        }
        DecoyOptions decoys = services
            .GetRequiredService<IOptions<DecoyOptions>>()
            .Value;
        if (decoys.Crackable && decoys.ValidateCrackableAtStartup)
        {
            await using AsyncServiceScope scope = services.CreateAsyncScope();
            PasswordPolicyChecker policy =
                scope.ServiceProvider.GetRequiredService<PasswordPolicyChecker>();
            if (
                await CrackablePassesAsync(decoys, policy, cancellationToken)
                < CrackableRequired
            )
            {
                throw new InvalidOperationException(
                    DetectionErrors.CrackableUnavailable
                        + ": fewer than "
                        + CrackableRequired
                        + " of "
                        + CrackableDraws
                        + " crackable candidates pass the password policy and the candidate checks."
                );
            }
        }
    }

    // How many of 100 crackable candidates the anonymous policy and every
    // IPasswordCandidateCheck accept.
    public static async Task<int> CrackablePassesAsync(
        DecoyOptions options,
        PasswordPolicyChecker policy,
        CancellationToken cancellationToken
    )
    {
        using var values = new DecoyValueGenerator(
            options.Key,
            await policy.PolicyAsync(null, cancellationToken)
        );
        int passed = 0;
        byte[] seed = new byte[32];
        try
        {
            for (int draw = 0; draw < CrackableDraws; draw++)
            {
                RandomNumberGenerator.Fill(seed);
                string candidate;
                try
                {
                    candidate = values.CrackablePassword(seed);
                }
                catch (InvalidOperationException)
                {
                    continue;
                }
                if (
                    await policy.CheckAsync(null, candidate, cancellationToken)
                    == PasswordPolicyResult.Accepted
                )
                {
                    passed++;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
        return passed;
    }

    // Without surrounding space or a trailing dot; null for no domain at
    // all. Compared ignoring case.
    public static string? Domain(string? domain)
    {
        string? value = domain?.Trim().TrimEnd('.');
        return string.IsNullOrEmpty(value) ? null : value;
    }

    private static bool LongEnough(ImmutableArray<byte> key) =>
        !key.IsDefault && key.Length >= DecoyOptions.MinimumKeyBytes;

    private static string? Recipients(DecoyOptions options)
    {
        if (options.EscrowRecipients.IsDefaultOrEmpty)
        {
            return "Invalid decoy options: EscrowRecipients needs at least one PEM P-256 public key.";
        }
        foreach (string pem in options.EscrowRecipients)
        {
            try
            {
                using ECDiffieHellman key = RegistryEscrow.Recipient(pem);
            }
            catch (ArgumentException)
            {
                return "Invalid decoy options: every EscrowRecipients value must be a PEM P-256 public key.";
            }
        }
        return null;
    }

    private static bool ValidActorKey(string? actorKey)
    {
        try
        {
            AuthenticationRules.ActorKey(actorKey!);
            return true;
        }
        catch (StrongAuthenticationException)
        {
            return false;
        }
    }
}
