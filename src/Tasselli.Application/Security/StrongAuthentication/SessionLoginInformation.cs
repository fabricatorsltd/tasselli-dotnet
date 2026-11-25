namespace Fabricators.Application.Security.StrongAuthentication;

/// <summary>Optional descriptive login data. Never use it as identity or assurance proof.</summary>
public sealed record SessionLoginInformation(
    string? UserAgent = null,
    string? IpAddress = null,
    string? DeviceName = null,
    string? ClientVersion = null,
    ClientReportedLocation? Location = null
)
{
    public override string ToString() => "[session login information]";
}

/// <summary>Unverified coordinates and consent declaration supplied by the client.</summary>
public sealed record ClientReportedLocation(
    double Latitude,
    double Longitude,
    double AccuracyMeters,
    DateTimeOffset CapturedAt,
    bool ConsentReported
)
{
    /// <summary>The product's consent record id or version, at most 128 characters; Foundation stores no consent records.</summary>
    public string? ConsentReference { get; init; }

    public override string ToString() => "[client-reported location]";
}
