using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Authentication;

public enum AccessIpPrecision
{
    Full,

    /// <summary>IPv4 /24, IPv6 /48.</summary>
    Truncated,
}

public enum AccessLocationPrecision
{
    /// <summary>Coordinates rounded to LocationDecimalPlaces; accuracy raised to the rounding error.</summary>
    Rounded,

    /// <summary>Stored as reported. State the purpose in the product's records of processing.</summary>
    Exact,
}

/// <summary>
/// The access context: client data of authentication events, an
/// authentication security feature independent of any audit trail. Every
/// capture is off by default and separate from SessionHttpOptions capture.
/// </summary>
public sealed class AccessContextOptions
{
    /// <summary>The trusted client IP (ClientIpExtensions.GetClientIp).</summary>
    public bool CaptureIpAddress { get; set; }

    /// <summary>The User-Agent header, cut to 512 characters.</summary>
    public bool CaptureUserAgent { get; set; }

    /// <summary>Device name and client version reported at login.</summary>
    public bool CaptureClientLabels { get; set; }

    /// <summary>A client-reported location with ConsentReported; never derived from the IP.</summary>
    public bool CaptureLocation { get; set; }

    public AccessIpPrecision IpPrecision { get; set; }

    public AccessLocationPrecision LocationPrecision { get; set; }

    /// <summary>0 to 6; 2 is about 1.1 km at the equator.</summary>
    public int LocationDecimalPlaces { get; set; } = 2;

    /// <summary>How long a context row is kept: 1 day to 10 years (3650 days).</summary>
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(180);

    public bool IsValid() =>
        Enum.IsDefined(IpPrecision)
        && Enum.IsDefined(LocationPrecision)
        && LocationDecimalPlaces is >= 0 and <= 6
        && Retention >= TimeSpan.FromDays(1)
        && Retention <= TimeSpan.FromDays(3650);
}

public static class AccessContextRegistration
{
    /// <summary>
    /// The access context accessor and options, validated at start. Needs
    /// UseFoundationAccessContext in the request pipeline to capture
    /// anything, and the EF store with AuthenticationAccessContextConfiguration
    /// mapped (AddFoundationAccessContextStore) to keep it. Needs no audit
    /// trail.
    /// </summary>
    public static IServiceCollection AddFoundationAccessContext(
        this IServiceCollection services,
        Action<AccessContextOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.TryAddSingleton(TimeProvider.System);
        services
            .AddOptions<AccessContextOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Configure access context precision and a retention of 1 day to 10 years."
            )
            .ValidateOnStart();
        services.TryAddSingleton<
            IAccessContextAccessor,
            AccessContextAccessor
        >();
        return services;
    }
}
