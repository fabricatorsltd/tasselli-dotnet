using System.Net;
using Microsoft.Extensions.DependencyInjection;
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

    // The host's resolver, or null when none is registered. It is built only
    // for a lookup, in a scope that ends with it: a lookup can outlive the
    // request, and shares nothing scoped with it.
    public static Func<
        IPAddress,
        CancellationToken,
        Task<ApproximateLocation?>
    >? From(IServiceProvider services)
    {
        if (
            !services
                .GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(IApproximateLocationResolver))
        )
        {
            return null;
        }
        IServiceScopeFactory scopes =
            services.GetRequiredService<IServiceScopeFactory>();
        return async (address, token) =>
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            return await scope
                .ServiceProvider.GetRequiredService<IApproximateLocationResolver>()
                .ResolveAsync(address, token);
        };
    }

    // Null without a resolver, for an address that is not public, and when
    // the lookup finds nothing or fails: it informs the person and never
    // stops an approval.
    public static async Task<ApproximateLocation?> ResolveAsync(
        Func<IPAddress, CancellationToken, Task<ApproximateLocation?>>? resolve,
        IPAddress? address,
        TimeSpan timeout,
        CancellationToken cancellationToken
    )
    {
        if (resolve is null)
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
        // Neither timed nor linked: a callback of the resolver that throws
        // would do so on the timer or in the abort of the request.
        var stop = new CancellationTokenSource();
        CancellationToken stopped = stop.Token;
        // On the pool, since a resolver may block before its first await.
        Task<ApproximateLocation?> lookup = Task.Run(
            () => resolve(address, stopped),
            CancellationToken.None
        );
        try
        {
            ApproximateLocation? found = await lookup.WaitAsync(
                timeout,
                cancellationToken
            );
            cancellationToken.ThrowIfCancellationRequested();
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
        finally
        {
            _ = EndAsync(lookup, stop);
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

    // Stops a lookup nobody waits for any more, never awaited by the request:
    // what the resolver or its callbacks throw or block ends here.
    private static async Task EndAsync(
        Task lookup,
        CancellationTokenSource stop
    )
    {
        if (!lookup.IsCompleted)
        {
            await stop.CancelAsync()
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        await lookup.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        stop.Dispose();
    }

    private static string? Name(string? value) =>
        value is null ? null : AuthenticationRules.Text(value, 64);

    // Never -0.0.
    private static double Round(double degrees) =>
        Math.Round(degrees, 1, MidpointRounding.AwayFromZero) + 0d;
}
