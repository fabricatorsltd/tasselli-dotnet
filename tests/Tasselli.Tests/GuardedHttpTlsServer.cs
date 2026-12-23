using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Tasselli.Tests;

// A private certificate authority for one test. Every name is unique, since
// Windows keeps the intermediates it has seen in a store.
internal sealed class TestAuthority : IDisposable
{
    public const string ServerUsage = "1.3.6.1.5.5.7.3.1";
    public const string ClientUsage = "1.3.6.1.5.5.7.3.2";

    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    // With its private key.
    public X509Certificate2 Certificate { get; }

    // Without its private key, as a host configures it.
    public X509Certificate2 Public =>
        X509CertificateLoader.LoadCertificate(Certificate.RawData);

    public TestAuthority(
        TestAuthority? issuer = null,
        bool authority = true,
        X509KeyUsageFlags? usage = X509KeyUsageFlags.KeyCertSign,
        int notBefore = -100,
        int notAfter = 100
    )
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = Request(
            "CN=Tasselli Test " + Guid.NewGuid().ToString("N"),
            key
        );
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(authority, false, 0, true)
        );
        if (usage is { } flags)
        {
            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(flags, true)
            );
        }
        Certificate = Sign(request, key, issuer, notBefore, notAfter);
    }

    public X509Certificate2 Server(
        string host,
        int notBefore = -10,
        int notAfter = 10,
        string usage = ServerUsage,
        string? issuerUrl = null
    )
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = Request("CN=" + host, key);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension([new Oid(usage)], false)
        );
        if (issuerUrl is not null)
        {
            request.CertificateExtensions.Add(
                new X509AuthorityInformationAccessExtension(null, [issuerUrl])
            );
        }
        return Sign(request, key, this, notBefore, notAfter);
    }

    public void Dispose() => Certificate.Dispose();

    private static CertificateRequest Request(string name, ECDsa key)
    {
        var request = new CertificateRequest(
            name,
            key,
            HashAlgorithmName.SHA256
        );
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false)
        );
        return request;
    }

    private static X509Certificate2 Sign(
        CertificateRequest request,
        ECDsa key,
        TestAuthority? issuer,
        int notBefore,
        int notAfter
    )
    {
        DateTimeOffset from = Now.AddDays(notBefore);
        DateTimeOffset to = Now.AddDays(notAfter);
        if (issuer is null)
        {
            return request.CreateSelfSigned(from, to);
        }
        // By name and key, so a leaf can outlive the certificate that signs it.
        using ECDsa issuerKey = issuer.Certificate.GetECDsaPrivateKey()!;
        using X509Certificate2 signed = request.Create(
            issuer.Certificate.SubjectName,
            X509SignatureGenerator.CreateForECDsa(issuerKey),
            from,
            to,
            RandomNumberGenerator.GetBytes(8)
        );
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(key);
        // Through PKCS#12, as Windows cannot serve TLS with an ephemeral key.
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pkcs12),
            null
        );
    }
}

// An HTTPS server on 127.0.0.1 that sends the certificates it is given and
// answers one request per connection.
internal sealed class TlsServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly SslStreamCertificateContext _context;
    private readonly string _answer;
    private readonly Task _loop;
    private int _connections;
    private int _requests;

    public int Port { get; }

    public int Connections => Volatile.Read(ref _connections);

    public int Requests => Volatile.Read(ref _requests);

    public TlsServer(
        X509Certificate2 certificate,
        X509Certificate2[]? sent = null,
        string answer =
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    )
    {
        _context = SslStreamCertificateContext.Create(
            certificate,
            [.. sent ?? []],
            offline: true
        );
        _answer = answer;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = ServeAsync();
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        try
        {
            _loop.Wait(TimeSpan.FromSeconds(5));
        }
        catch (AggregateException) { }
        _stop.Dispose();
    }

    private async Task ServeAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient accepted;
            try
            {
                accepted = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception) when (_stop.IsCancellationRequested)
            {
                return;
            }
            Interlocked.Increment(ref _connections);
            using (accepted)
            {
                try
                {
                    await AnswerAsync(accepted);
                }
                catch (Exception error)
                    when (error
                            is IOException
                                or SocketException
                                or AuthenticationException
                                or OperationCanceledException
                    )
                {
                    // The client refused the certificate or went away.
                }
            }
        }
    }

    private async Task AnswerAsync(TcpClient accepted)
    {
        await using var stream = new SslStream(accepted.GetStream());
        await stream.AuthenticateAsServerAsync(
            new SslServerAuthenticationOptions
            {
                ServerCertificateContext = _context,
            },
            _stop.Token
        );
        string received = "";
        byte[] buffer = new byte[4096];
        while (!received.Contains("\r\n\r\n", StringComparison.Ordinal))
        {
            int read = await stream.ReadAsync(buffer, _stop.Token);
            if (read == 0)
            {
                return;
            }
            received += Encoding.ASCII.GetString(buffer, 0, read);
        }
        Interlocked.Increment(ref _requests);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(_answer), _stop.Token);
    }
}
