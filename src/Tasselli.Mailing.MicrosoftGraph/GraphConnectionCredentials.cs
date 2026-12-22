using System.Security.Cryptography.X509Certificates;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>
/// Host port that opens the application credential of one connection. It runs
/// in a scope of its own that outlives the caller: use
/// MailConnection.DatabaseIndex, never the current user or tenant.
/// </summary>
public interface IGraphConnectionCredentials
{
    /// <summary>
    /// Null when the connection has no usable credential. Tasselli disposes the
    /// result, so return a new instance each time. The directory id must come
    /// from a validated administrator sign-in, never from text a customer typed.
    /// </summary>
    Task<GraphApplicationCredential?> OpenAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    );
}

/// <summary>Runtime-only credential of one Entra ID application, used for one token request.</summary>
public sealed class GraphApplicationCredential : IDisposable
{
    private readonly string _tenantId;
    private readonly string _clientId;
    private readonly X509Certificate2? _certificate;
    private readonly GraphClientAssertionAlgorithm _algorithm;
    private readonly string? _secret;

    private GraphApplicationCredential(
        string tenantId,
        string clientId,
        X509Certificate2? certificate,
        GraphClientAssertionAlgorithm algorithm,
        string? secret
    )
    {
        _tenantId = tenantId;
        _clientId = clientId;
        _certificate = certificate;
        _algorithm = algorithm;
        _secret = secret;
    }

    /// <summary>Takes ownership of the certificate, which needs an RSA private key of at least 2048 bits.</summary>
    public static GraphApplicationCredential FromCertificate(
        string tenantId,
        string clientId,
        X509Certificate2 certificate,
        GraphClientAssertionAlgorithm algorithm =
            GraphClientAssertionAlgorithm.Ps256
    ) => new(tenantId, clientId, certificate, algorithm, null);

    public static GraphApplicationCredential FromSecret(
        string tenantId,
        string clientId,
        string secret
    ) =>
        new(
            tenantId,
            clientId,
            null,
            GraphClientAssertionAlgorithm.Ps256,
            secret
        );

    public void Dispose() => _certificate?.Dispose();

    public override string ToString() => "[Graph application credential]";

    internal GraphApplicationTokenOptions ToOptions(
        GraphConnectionTokenOptions host
    ) =>
        new()
        {
            Authority = host.Authority,
            AllowUnencryptedLoopback = host.AllowUnencryptedLoopback,
            TenantId = _tenantId,
            ClientId = _clientId,
            ClientCertificate = _certificate,
            AssertionAlgorithm = _algorithm,
            ClientSecret = _secret,
            TimeoutMilliseconds = host.TimeoutMilliseconds,
            RefreshBeforeExpiry = host.RefreshBeforeExpiry,
        };
}
