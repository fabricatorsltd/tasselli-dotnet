using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// The restriction kinds the identity and password routes admit, read once
/// when MapTasselliIdentity or MapTasselliPasswordRoutes maps them. An empty
/// list admits no restricted session; /state always admits every kind.
/// </summary>
public sealed class TasselliIdentityRouteOptions
{
    /// <summary>Kinds admitted by password reauthentication and change, the factor listing, factor enrollment and recovery codes. Defaults to SetupRequired, EnrollmentOnly and PasswordChangeRequired.</summary>
    public IList<SessionRestrictionKind> RepairKinds { get; set; } =
    [
        SessionRestrictionKind.SetupRequired,
        SessionRestrictionKind.EnrollmentOnly,
        SessionRestrictionKind.PasswordChangeRequired,
    ];

    /// <summary>Kinds admitted by the step-up routes. Defaults to SetupRequired and EnrollmentOnly.</summary>
    public IList<SessionRestrictionKind> SetupKinds { get; set; } =
    [
        SessionRestrictionKind.SetupRequired,
        SessionRestrictionKind.EnrollmentOnly,
    ];

    internal static TasselliIdentityRouteOptions Read(
        Action<TasselliIdentityRouteOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(configure);
        var options = new TasselliIdentityRouteOptions();
        configure(options);
        return new TasselliIdentityRouteOptions
        {
            RepairKinds = Checked(options.RepairKinds, nameof(RepairKinds)),
            SetupKinds = Checked(options.SetupKinds, nameof(SetupKinds)),
        };
    }

    private static SessionRestrictionKind[] Checked(
        IList<SessionRestrictionKind>? kinds,
        string name
    )
    {
        if (kinds is null)
        {
            throw new ArgumentException(
                $"TasselliIdentityRouteOptions.{name} must not be null.",
                name
            );
        }
        SessionRestrictionKind[] copy = [.. kinds];
        if (copy.Any(kind => !Enum.IsDefined(kind)))
        {
            throw new ArgumentOutOfRangeException(
                name,
                $"TasselliIdentityRouteOptions.{name} contains a value that is not a SessionRestrictionKind."
            );
        }
        return copy;
    }
}
