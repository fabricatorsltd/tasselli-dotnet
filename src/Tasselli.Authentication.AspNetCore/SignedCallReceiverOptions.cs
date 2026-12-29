using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>The authentication scheme of a signed call and the claims of its principal, which has no session claim, no role and no name identifier.</summary>
public static class SignedCallDefaults
{
    /// <summary>The authentication scheme, which is also the challenge of a refused request.</summary>
    public const string Scheme = "TasselliSignedCall";

    /// <summary>The name of the service that made the call.</summary>
    public const string CallerClaim = "tasselli:call_caller";

    /// <summary>The id of the request, new for each attempt.</summary>
    public const string RequestIdClaim = "tasselli:call_id";

    /// <summary>The identity authority of the person, from the options of the caller.</summary>
    public const string AuthorityClaim = "tasselli:call_authority";

    /// <summary>The user id of the person, a GUID in lowercase D form.</summary>
    public const string UserClaim = "tasselli:call_user";

    /// <summary>The account id of the call.</summary>
    public const string AccountClaim = "tasselli:call_account";
}

/// <summary>The options of a service that takes signed calls. A value outside its range stops the start.</summary>
public sealed class SignedCallReceiverOptions
{
    internal const int MaximumCallers = 16;
    internal const int MaximumOpenPaths = 8;

    /// <summary>The name of this service, which every call for it has signed: 1 to 64 of A-Z a-z 0-9 . _ - and another one for each environment.</summary>
    public string Name { get; set; } = "";

    /// <summary>The services that may call, by name; 16 at most. RequireSignedCall names them as they are written here.</summary>
    public IDictionary<string, SignedCallerOptions> Callers { get; } =
        new Dictionary<string, SignedCallerOptions>(StringComparer.Ordinal);

    /// <summary>The request targets that a GET or HEAD reaches without a call, also over plain HTTP, such as those of health probes; 8 at most. A target is compared as sent, and one with a query is never open.</summary>
    public IList<string> OpenPaths { get; } = [];

    /// <summary>The largest body of a signed command, in bytes: 0 to 65536. With 0, the default, only GET and HEAD are accepted. Any other value also accepts POST, PUT, PATCH and DELETE, without a body or with one of application/json in UTF-8, whose signed digest is checked before the endpoint runs.</summary>
    public int MaximumCommandBytes { get; set; }

    /// <summary>How old a call may be: 10 seconds to 5 minutes, 60 seconds by default. A copied request works that long, unless the endpoint has RefuseRepeatedSignedCall.</summary>
    public TimeSpan MaximumAge { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>How far the clock of a caller may be ahead: 0 to 60 seconds, 10 seconds by default.</summary>
    public TimeSpan ClockLead { get; set; } = TimeSpan.FromSeconds(10);
}

/// <summary>A service that may call this one.</summary>
public sealed class SignedCallerOptions
{
    /// <summary>The path of the PEM file with one to three public keys of the caller, or with the word none, which locks it out. The file is read again every minute.</summary>
    public string PublicKeysFile { get; set; } = "";

    /// <summary>The identity authority of the persons that the caller calls for. It is not sent, so write the value that the caller has.</summary>
    public string Authority { get; set; } = "";
}

internal sealed class SignedCallReceiverOptionsValidator(
    IServiceProvider services
) : IValidateOptions<SignedCallReceiverOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        SignedCallReceiverOptions options
    )
    {
        List<string> failures = [];
        Require(
            SignedCallFormat.IsName(options.Name),
            "Name has 1 to 64 characters of A-Z a-z 0-9 . _ -"
        );
        Require(
            options.Callers.Count <= SignedCallReceiverOptions.MaximumCallers,
            "Callers has 16 entries at most."
        );
        foreach ((string caller, SignedCallerOptions? value) in options.Callers)
        {
            if (!SignedCallFormat.IsName(caller))
            {
                failures.Add(
                    "The name of a caller has 1 to 64 characters of A-Z a-z 0-9 . _ -"
                );
                continue;
            }
            Require(
                !string.IsNullOrWhiteSpace(value?.PublicKeysFile),
                $"The caller {caller} needs PublicKeysFile."
            );
            Require(
                value?.Authority is { Length: <= 128 } authority
                    && !string.IsNullOrWhiteSpace(authority)
                    && !authority.Any(char.IsControl),
                $"The caller {caller} needs Authority, 128 characters at most."
            );
        }
        Require(
            options.OpenPaths.Count
                <= SignedCallReceiverOptions.MaximumOpenPaths,
            "OpenPaths has 8 entries at most."
        );
        Require(
            options.OpenPaths.All(SignedCallOpenPath.IsValid),
            "An entry of OpenPaths is a path such as /health/live, with a slash first, no query, no percent-encoding and no empty or dot segment."
        );
        Require(
            options.MaximumCommandBytes
                is >= 0
                    and <= SignedCallFormat.MaximumBodyBytes,
            "MaximumCommandBytes is 0 to 65536."
        );
        Require(
            options.MaximumAge >= TimeSpan.FromSeconds(10)
                && options.MaximumAge <= TimeSpan.FromMinutes(5),
            "MaximumAge is 10 seconds to 5 minutes."
        );
        Require(
            options.ClockLead >= TimeSpan.Zero
                && options.ClockLead <= TimeSpan.FromSeconds(60),
            "ClockLead is 0 to 60 seconds."
        );
        if (services.GetService<IConfiguration>() is { } configuration)
        {
            try
            {
                ClientIpExtensions.EnsureHostForwardedHeadersOff(configuration);
            }
            catch (InvalidOperationException)
            {
                failures.Add(
                    "Signed calls cannot run with ASPNETCORE_FORWARDEDHEADERS_ENABLED (FORWARDEDHEADERS_ENABLED) on: any peer could declare that its plain HTTP request came over HTTPS."
                );
            }
        }
        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);

        void Require(bool condition, string failure)
        {
            if (!condition)
            {
                failures.Add(failure);
            }
        }
    }
}

// The entries of OpenPaths. One that Kestrel would read as another path is
// refused, so an entry opens what it says.
internal static class SignedCallOpenPath
{
    public static bool IsValid(string? entry)
    {
        if (!SignedCallFormat.IsTarget(entry))
        {
            return false;
        }
        string path = PathOf(entry!);
        return path.Length == 0
            || path.Split('/')
                .All(segment =>
                    segment is not ("" or "." or "..")
                    && segment.All(character =>
                        char.IsAsciiLetterOrDigit(character)
                        || character is '.' or '_' or '~' or '-'
                    )
                );
    }

    // Without the first slash.
    public static string PathOf(string entry) => entry[1..];
}
