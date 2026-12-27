using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Logging;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// Certificates for the server of signed calls, one set for the process: on
// macOS each one with a private key opens a temporary keychain.
internal static class SignedCallTestAuthority
{
    private static readonly (X509Certificate2 Certificate, ECDsa Key) First =
        Authority("CN=first root", null);

    private static readonly (X509Certificate2 Certificate, ECDsa Key) Second =
        Authority("CN=second root", null);

    private static readonly (X509Certificate2 Certificate, ECDsa Key) Middle =
        Authority("CN=intermediate", First);

    public static string FirstRoot =>
        First.Certificate.ExportCertificatePem() + "\n";

    public static string SecondRoot =>
        Second.Certificate.ExportCertificatePem() + "\n";

    public static SslStreamCertificateContext UnderFirst { get; } =
        Server(First, "localhost", 1);

    public static SslStreamCertificateContext UnderSecond { get; } =
        Server(Second, "localhost", 1);

    public static SslStreamCertificateContext UnderIntermediate { get; } =
        Server(Middle, "localhost", 1);

    public static SslStreamCertificateContext OfAnotherHost { get; } =
        Server(First, "another.example", 1);

    public static SslStreamCertificateContext Expired { get; } =
        Server(First, "localhost", -1);

    private static (X509Certificate2, ECDsa) Authority(
        string name,
        (X509Certificate2 Certificate, ECDsa Key)? issuer
    )
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            name,
            key,
            HashAlgorithmName.SHA256
        );
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true)
        );
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false)
        );
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (issuer is not { } parent)
        {
            return (
                request.CreateSelfSigned(now.AddDays(-9), now.AddDays(9)),
                key
            );
        }
        return (
            request.Create(
                parent.Certificate.SubjectName,
                X509SignatureGenerator.CreateForECDsa(parent.Key),
                now.AddDays(-8),
                now.AddDays(8),
                RandomNumberGenerator.GetBytes(8)
            ),
            key
        );
    }

    private static SslStreamCertificateContext Server(
        (X509Certificate2 Certificate, ECDsa Key) issuer,
        string host,
        int daysLeft
    )
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            "CN=" + host,
            key,
            HashAlgorithmName.SHA256
        );
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension([new("1.3.6.1.5.5.7.3.1")], false)
        );
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 bare = request.Create(
            issuer.Certificate.SubjectName,
            X509SignatureGenerator.CreateForECDsa(issuer.Key),
            now.AddDays(-3),
            now.AddDays(daysLeft),
            RandomNumberGenerator.GetBytes(8)
        );
        using X509Certificate2 whole = bare.CopyWithPrivateKey(key);
        X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
            whole.Export(X509ContentType.Pkcs12),
            null
        );
        // Disposing deletes the temporary keychain.
        AppDomain.CurrentDomain.ProcessExit += (_, _) => certificate.Dispose();
        return SslStreamCertificateContext.Create(
            certificate,
            [issuer.Certificate],
            offline: true
        );
    }
}

// What arrived at the server, as it was sent.
internal sealed record SignedCallArrival(
    string Method,
    string Target,
    IReadOnlyDictionary<string, string[]> Headers
)
{
    // Null when a part has not its form, a header is there twice or no key of
    // the caller made the signature.
    public SignedCallMessage? Verify(SignedCallPublicKey key)
    {
        string[] values =
        [
            .. SignedCallFormat.Headers.Select(name =>
                Headers.TryGetValue(name, out string[]? found)
                && found.Length == 1
                    ? found[0]
                    : ""
            ),
        ];
        var headers = new SignedCallHeaders(
            values[0],
            values[1],
            values[2],
            values[3],
            values[4],
            values[5],
            values[6]
        );
        return
            SignedCallMessage.TryRead(
                Method,
                Target,
                headers,
                out SignedCallMessage? message
            ) && message.IsSignedBy(key)
            ? message
            : null;
    }
}

// Kestrel with TLS on this machine, which keeps every request.
internal sealed class SignedCallTestServer : IAsyncDisposable
{
    private readonly ConcurrentQueue<SignedCallArrival> _arrivals = new();
    private readonly WebApplication _app;

    public Uri Address { get; private set; } = null!;

    public SslStreamCertificateContext Certificate { get; set; } =
        SignedCallTestAuthority.UnderFirst;

    public Func<HttpContext, Task> Answer { get; set; } =
        http => http.Response.WriteAsync("answer");

    public SignedCallArrival[] Arrivals => [.. _arrivals];

    private SignedCallTestServer()
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(options =>
            options.Listen(IPAddress.Loopback, 0, listen =>
                listen.UseHttps(
                    new TlsHandshakeCallbackOptions
                    {
                        OnConnection = _ =>
                            ValueTask.FromResult(
                                new SslServerAuthenticationOptions
                                {
                                    ServerCertificateContext = Certificate,
                                }
                            ),
                    }
                )
            )
        );
        _app = builder.Build();
        _app.Run(http =>
        {
            _arrivals.Enqueue(
                new(
                    http.Request.Method,
                    http.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget,
                    http.Request.Headers.ToDictionary(
                        header => header.Key,
                        header => header.Value.ToArray()!,
                        StringComparer.OrdinalIgnoreCase
                    )!
                )
            );
            return Answer(http);
        });
    }

    public static async Task<SignedCallTestServer> StartAsync()
    {
        var server = new SignedCallTestServer();
        await server._app.StartAsync();
        server.Address = new(
            "https://localhost:" + new Uri(server._app.Urls.Single()).Port
        );
        return server;
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}
