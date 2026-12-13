using System.Net;
using System.Net.Sockets;

namespace Tasselli.Authentication.Access;

// The three results of a country lookup.
internal enum CountryStatus
{
    Resolved = 0,
    NoCountry = 1,
    Failed = 2,
}

internal readonly record struct CountryResolution(
    CountryStatus Status,
    string? Code
)
{
    // The value the audit and the signals use: the code, "unknown" for no
    // country and "unresolved" for a failed resolution.
    public string Label =>
        Status switch
        {
            CountryStatus.Resolved => Code!,
            CountryStatus.NoCountry => "unknown",
            _ => "unresolved",
        };
}

internal enum CountryVerdict
{
    Continue = 0,
    Deny = 1,
    Unavailable = 2,
}

// Country semantics over an already resolved value. Caching and the
// resolver's own timeout belong to the transport wiring; here only the
// 200 ms budget bounds a resolver that hangs.
internal static class AccessCountries
{
    public static readonly TimeSpan Budget = TimeSpan.FromMilliseconds(200);

    public static bool IsCode(string? value) =>
        value is { Length: 2 } && value.All(c => c is >= 'A' and <= 'Z');

    public static async ValueTask<CountryResolution> ResolveAsync(
        ICountryResolver? resolver,
        IPAddress? address,
        CancellationToken cancellationToken
    )
    {
        // Normalized as AccessRange.TryValue reads it: a scope id is no
        // usable address, and an IPv4-mapped IPv6 address is its IPv4 one.
        if (
            address is null
            || address.AddressFamily == AddressFamily.InterNetworkV6
                && address.ScopeId != 0
        )
        {
            return new CountryResolution(CountryStatus.NoCountry, null);
        }
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        if (resolver is null)
        {
            return new CountryResolution(CountryStatus.Failed, null);
        }
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        budget.CancelAfter(Budget);
        try
        {
            string? raw = await resolver
                .ResolveAsync(address, budget.Token)
                .AsTask()
                .WaitAsync(Budget, cancellationToken);
            string? code = raw?.ToUpperInvariant();
            return IsCode(code)
                ? new CountryResolution(CountryStatus.Resolved, code)
                : new CountryResolution(CountryStatus.NoCountry, null);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A failing resolver is a failed resolution, not a failed request.
        catch (Exception)
#pragma warning restore CA1031
        {
            return new CountryResolution(CountryStatus.Failed, null);
        }
    }

    // A deny list matches only a known country in it. An allow-only list
    // denies every other country and no country, and a failed resolution is
    // Unavailable, never a Deny and never a pass.
    public static CountryVerdict Judge(
        CountryConditions? conditions,
        CountryResolution resolution
    )
    {
        if (conditions is null)
        {
            return CountryVerdict.Continue;
        }
        bool known = resolution.Status == CountryStatus.Resolved;
        if (!conditions.AllowOnlyCountries.IsDefaultOrEmpty)
        {
            if (resolution.Status == CountryStatus.Failed)
            {
                return CountryVerdict.Unavailable;
            }
            if (
                !known
                || !conditions.AllowOnlyCountries.Contains(resolution.Code!)
            )
            {
                return CountryVerdict.Deny;
            }
        }
        if (
            known
            && !conditions.DenyCountries.IsDefaultOrEmpty
            && conditions.DenyCountries.Contains(resolution.Code!)
        )
        {
            return CountryVerdict.Deny;
        }
        return CountryVerdict.Continue;
    }
}
