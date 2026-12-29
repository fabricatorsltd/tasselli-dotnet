using System.Net;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.Net;

namespace Tasselli.Authentication;

/// <summary>Host supplied lookup of where the browser that asks for a device key approval seems to be, for the app to show; no geolocation database is bundled. Without a registered resolver nothing is looked up and the app sees no location.</summary>
public interface IApproximateLocationResolver
{
    /// <summary>The approximate location of a public address, or null for none. Called once when an approval begins. An exception, an invalid value or no answer within DeviceKeyApprovalOptions.LocationTimeout is a failed lookup, and the approval goes on without a location.</summary>
    ValueTask<ApproximateLocation?> ResolveAsync(
        IPAddress address,
        CancellationToken cancellationToken
    );
}

/// <summary>The area an address seems to be in, from an IP geolocation source: approximate, often wrong, and never a position the browser reported. Tasselli keeps less than it is given: no city and no center above 100 km of radius, no region above 500 km.</summary>
/// <param name="Country">The ISO 3166-1 alpha-2 code.</param>
/// <param name="Region">The display name of the region, 1 to 64 characters, or null when unknown.</param>
/// <param name="City">The display name of the city, 1 to 64 characters, or null when unknown.</param>
/// <param name="RadiusKilometers">The uncertainty of the source, 1 to 20000. With a center it is kept as 11 at least, the precision of the center.</param>
public sealed record ApproximateLocation(
    string Country,
    string? Region,
    string? City,
    int RadiusKilometers
)
{
    /// <summary>The latitude of the center of the area, -90 to 90, or null; set both coordinates or neither. Kept with one decimal, about 11 km.</summary>
    public double? Latitude { get; init; }

    /// <summary>The longitude of the center of the area, -180 to 180, or null; set both coordinates or neither. Kept with one decimal.</summary>
    public double? Longitude { get; init; }

    public override string ToString() => "[approximate location]";
}

// The lookup of an approval's begin and what is kept of its answer.
internal static class ApproximateLocations
{
    private const int CityRadius = 100;
    private const int RegionRadius = 500;

    // One decimal degree in kilometers: a smaller circle around a rounded
    // center would claim more than the center holds.
    private const int CenterRadius = 11;

    // Null without a resolver, for an address that is not public, and when
    // the lookup finds nothing or fails: it informs the person and never
    // stops an approval.
    public static async Task<ApproximateLocation?> ResolveAsync(
        IApproximateLocationResolver? resolver,
        IPAddress? address,
        TimeSpan timeout,
        CancellationToken cancellationToken
    )
    {
        if (resolver is null)
        {
            return null;
        }
        if (
            address is null
            || !GuardedHttpClientFactory.IsPublicAddress(address)
        )
        {
            DeviceKeyApprovalTelemetry.Located(DeviceKeyApprovalTelemetry.None);
            return null;
        }
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        budget.CancelAfter(timeout);
        try
        {
            ApproximateLocation? found = await resolver
                .ResolveAsync(address, budget.Token)
                .AsTask()
                .WaitAsync(timeout, cancellationToken);
            ApproximateLocation? kept = found is null ? null : Coarsen(found);
            DeviceKeyApprovalTelemetry.Located(
                kept is null
                    ? DeviceKeyApprovalTelemetry.None
                    : DeviceKeyApprovalTelemetry.Resolved
            );
            return kept;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A failing resolver is a failed lookup; its message could name the address, so it is only counted.
        catch (Exception)
#pragma warning restore CA1031
        {
            DeviceKeyApprovalTelemetry.Located(
                DeviceKeyApprovalTelemetry.Failed
            );
            return null;
        }
    }

    // What is kept of a valid answer; an invalid one throws. The center goes
    // with the city, which it would give back.
    internal static ApproximateLocation Coarsen(ApproximateLocation found)
    {
        string? country = found.Country?.ToUpperInvariant();
        if (
            !AccessCountries.IsCode(country)
            || found.RadiusKilometers is < 1 or > 20_000
            || found.Latitude is null != found.Longitude is null
            || found.Latitude is not (null or >= -90 and <= 90)
            || found.Longitude is not (null or >= -180 and <= 180)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        string? region = Name(found.Region);
        string? city = Name(found.City);
        int radius = found.RadiusKilometers;
        bool near = radius <= CityRadius;
        bool centered = near && found.Latitude is not null;
        return new(
            country!,
            radius <= RegionRadius ? region : null,
            near ? city : null,
            centered ? Math.Max(radius, CenterRadius) : radius
        )
        {
            Latitude = centered ? Round(found.Latitude!.Value) : null,
            Longitude = centered ? Round(found.Longitude!.Value) : null,
        };
    }

    private static string? Name(string? value) =>
        value is null ? null : AuthenticationRules.Text(value, 64);

    // Never -0.0.
    private static double Round(double degrees) =>
        Math.Round(degrees, 1, MidpointRounding.AwayFromZero) + 0d;
}
