using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MailKit.Net.Smtp;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Kernel.Net;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

/// <summary>ConnectedSmtpOptions.AllowAddress against real servers on loopback, for a mail and for a connection check.</summary>
public sealed class SmtpAddressRuleTests
{
    // In no DNS, so a connection by name would not reach the test server.
    private const string Name = "mail.example.test";

    // The name in the certificate of the TLS fixture.
    private const string CertificateName = "wrong-host.example.test";

    // Shorter than the timeout of Settings, so that a test about something else
    // fails when only the timeout ends it.
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Theory]
    [InlineData("127.0.0.1", SmtpSecurity.Tls)]
    [InlineData("127.0.0.1", SmtpSecurity.StartTls)]
    [InlineData("127.0.0.1", SmtpSecurity.UnencryptedLoopback)]
    [InlineData("::ffff:127.0.0.1", SmtpSecurity.StartTls)]
    [InlineData("localhost", SmtpSecurity.StartTls)]
    public async Task ARefusedServerIsAnInvalidConfigurationWithoutAConnection(
        string host,
        SmtpSecurity security
    )
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        await using ServiceProvider provider = Provider(
            Settings(host, Port(listener), security),
            options =>
                options.AllowAddress = GuardedHttpClientFactory.IsPublicAddress
        );

        await AssertRefusedAsync(provider);
        Assert.False(listener.Pending());
    }

    [Theory]
    [InlineData("127.0.0.1", "10.0.0.1")]
    [InlineData("10.0.0.1", "127.0.0.1")]
    public async Task OneRefusedAddressRefusesTheName(
        string first,
        string second
    )
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        await using ServiceProvider provider = Provider(
            Settings(Name, Port(listener), SmtpSecurity.StartTls),
            options =>
            {
                options.AllowAddress = IPAddress.IsLoopback;
                options.Resolve = Answer(first, second);
            }
        );

        await AssertRefusedAsync(provider);
        Assert.False(listener.Pending());
    }

    [Fact]
    public async Task TheRuleSeesEveryAddressAndAMappedOneAsIPv4()
    {
        var seen = new ConcurrentQueue<string>();
        await using ServiceProvider provider = Provider(
            Settings(Name, 587, SmtpSecurity.StartTls),
            options =>
            {
                options.AllowAddress = address =>
                {
                    seen.Enqueue(address.ToString());
                    return address.ToString() != "192.0.2.3";
                };
                options.Resolve = Answer(
                    "::ffff:192.0.2.1",
                    "2001:db8::2",
                    "192.0.2.3"
                );
            }
        );

        await AssertRefusedAsync(provider);
        string[] asked = ["192.0.2.1", "2001:db8::2", "192.0.2.3"];
        Assert.Equal([.. asked, .. asked], seen);
    }

    [Fact]
    public async Task ARuleThatThrowsRefusesTheServer()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        await using ServiceProvider provider = Provider(
            Settings("127.0.0.1", Port(listener), SmtpSecurity.StartTls),
            options =>
                options.AllowAddress = _ =>
                    throw new InvalidOperationException("rule-canary")
        );

        await AssertRefusedAsync(provider);
        Assert.False(listener.Pending());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheServerIsResolvedOnceAndReachedAtTheAddressTheRuleSaw(
        bool send
    )
    {
        await using var server = new MailTests.SmtpFixture(false);
        int resolutions = 0;
        await using ServiceProvider provider = Provider(
            Settings(Name, server.Port, SmtpSecurity.UnencryptedTrustedRelay),
            options =>
            {
                options.AllowAddress = IPAddress.IsLoopback;
                // The answer changes after the first resolution.
                options.Resolve = (host, token) =>
                    Answer(
                        host == Name
                        && Interlocked.Increment(ref resolutions) == 1
                            ? "127.0.0.1"
                            : "192.0.2.1"
                    )(host, token);
            }
        );

        await RunAsync(provider, send);
        Assert.Contains(server.Commands, command =>
            command.StartsWith("EHLO", StringComparison.Ordinal)
        );
        Assert.Equal(send, server.Body.Task.IsCompletedSuccessfully);
        Assert.Equal(1, resolutions);
    }

    [Theory]
    [InlineData(SmtpSecurity.Tls, CertificateName, true)]
    [InlineData(SmtpSecurity.StartTls, CertificateName, true)]
    [InlineData(SmtpSecurity.Tls, Name, false)]
    [InlineData(SmtpSecurity.StartTls, Name, false)]
    public async Task TlsChecksTheNameOfTheServerUnderTheRule(
        SmtpSecurity security,
        string host,
        bool matches
    )
    {
        await using var server = new SmtpTlsTests.TlsFixture(security);
        (SslPolicyErrors errors, _) = await HandshakeAsync(
            Settings(host, server.Port, security),
            new(_ => true, Answer("127.0.0.1"))
        );
        Assert.Equal(
            !matches,
            errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)
        );
        Assert.Equal(host, server.TargetHostName);
    }

    [Theory]
    [InlineData(SmtpSecurity.Tls, true)]
    [InlineData(SmtpSecurity.StartTls, true)]
    [InlineData(SmtpSecurity.Tls, false)]
    [InlineData(SmtpSecurity.StartTls, false)]
    public async Task OnlyTheRuleChecksTheCertificateOffline(
        SmtpSecurity security,
        bool ruled
    )
    {
        await using var server = new SmtpTlsTests.TlsFixture(security);
        (_, X509ChainPolicy policy) = await HandshakeAsync(
            Settings("127.0.0.1", server.Port, security),
            ruled ? new(_ => true, Dns.GetHostAddressesAsync) : null
        );
        Assert.Equal(ruled, policy.DisableCertificateDownloads);
        Assert.Equal(
            ruled ? X509RevocationMode.NoCheck : X509RevocationMode.Online,
            policy.RevocationMode
        );
    }

    [IssuerDownloadTheory]
    [InlineData(SmtpSecurity.Tls, SmtpCertificateValidation.Strict)]
    [InlineData(
        SmtpSecurity.Tls,
        SmtpCertificateValidation.SkipRevocationCheck
    )]
    [InlineData(SmtpSecurity.Tls, SmtpCertificateValidation.InsecureAcceptAny)]
    [InlineData(SmtpSecurity.StartTls, SmtpCertificateValidation.Strict)]
    [InlineData(
        SmtpSecurity.StartTls,
        SmtpCertificateValidation.SkipRevocationCheck
    )]
    [InlineData(
        SmtpSecurity.StartTls,
        SmtpCertificateValidation.InsecureAcceptAny
    )]
    public async Task CheckingTheCertificateSendsNoRequestUnderTheRule(
        SmtpSecurity security,
        SmtpCertificateValidation validation
    )
    {
        using var issuer = new TcpListener(IPAddress.Loopback, 0);
        issuer.Start();
        using X509Certificate2 certificate = CertificateWithoutItsIssuer(
            $"http://{issuer.LocalEndpoint}/issuer.cer"
        );
        // Offline, so that the server itself does not look for the issuer.
        var context = SslStreamCertificateContext.Create(
            certificate,
            null,
            offline: true
        );
        foreach (bool send in new[] { true, false })
        {
            await using var server = new SmtpTlsTests.TlsFixture(
                security,
                certificate: context
            );
            SmtpOptions settings = Settings("127.0.0.1", server.Port, security);
            settings.CertificateValidation = validation;
            await using ServiceProvider provider = Provider(settings, options =>
                options.AllowAddress = IPAddress.IsLoopback
            );
            if (validation == SmtpCertificateValidation.InsecureAcceptAny)
            {
                await RunAsync(provider, send);
                Assert.True(server.Encrypted);
            }
            else
            {
                Assert.Equal(
                    (MailFailure.Unavailable, new(MailTransportCause.Tls)),
                    await FailAsync(provider, send)
                );
            }
        }
        Assert.False(issuer.Pending());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AResolverOrARuleThatDoesNotAnswerEndsWithTheTimeout(
        bool resolver
    )
    {
        var never = new TaskCompletionSource<IPAddress[]>();
        var blocked = new TaskCompletionSource<bool>();
        SmtpOptions settings = Settings(Name, 587, SmtpSecurity.StartTls);
        settings.TimeoutMilliseconds = 1000;
        await using ServiceProvider provider = Provider(settings, options =>
        {
            options.AllowAddress = _ => blocked.Task.GetAwaiter().GetResult();
            options.Resolve = resolver
                ? (_, _) => never.Task
                : Answer("127.0.0.1");
        });
        try
        {
            foreach (bool send in new[] { true, false })
            {
                Assert.Equal(
                    (MailFailure.Unavailable, new(MailTransportCause.Timeout)),
                    // Not on this thread, which a rule must not block.
                    await Task.Run(() => FailAsync(provider, send))
                        .WaitAsync(Guard)
                );
            }
        }
        finally
        {
            blocked.SetResult(false);
        }
    }

    // A host can log what reaches the event, which is process wide, so by a
    // mark.
    [Fact]
    public async Task TheLateFailureOfAResolverLeftBehindIsObserved()
    {
        string mark = Guid.NewGuid().ToString();
        int unobserved = 0;
        void Count(object? sender, UnobservedTaskExceptionEventArgs late)
        {
            if (
                late
                    .Exception.ToString()
                    .Contains(mark, StringComparison.Ordinal)
            )
            {
                Interlocked.Increment(ref unobserved);
            }
        }
        TaskScheduler.UnobservedTaskException += Count;
        try
        {
            // Off the context of the test, the failure ends the resolution
            // before LeaveBehindAsync returns.
            await Task.Run(() => LeaveBehindAsync(mark));
            for (int pass = 0; pass < 3; pass++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Count;
        }

        Assert.Equal(0, unobserved);
    }

    // The server goes silent before its greeting, before the handshake and
    // after it.
    [Theory]
    [InlineData(SmtpSecurity.StartTls, SmtpSecurity.Tls, false)]
    [InlineData(SmtpSecurity.Tls, SmtpSecurity.Tls, false)]
    [InlineData(SmtpSecurity.StartTls, SmtpSecurity.StartTls, false)]
    [InlineData(SmtpSecurity.Tls, SmtpSecurity.Tls, true)]
    [InlineData(SmtpSecurity.StartTls, SmtpSecurity.StartTls, true)]
    public async Task AServerThatGoesSilentEndsWithTheTimeout(
        SmtpSecurity security,
        SmtpSecurity fixture,
        bool handshake
    )
    {
        await using var server = new SmtpTlsTests.TlsFixture(
            fixture,
            handshake
        );
        SmtpOptions settings = Settings("127.0.0.1", server.Port, security);
        settings.CertificateValidation =
            SmtpCertificateValidation.InsecureAcceptAny;
        settings.TimeoutMilliseconds = 1000;
        await using ServiceProvider provider = Provider(settings, options =>
            options.AllowAddress = IPAddress.IsLoopback
        );

        Assert.Equal(
            (MailFailure.Unavailable, new(MailTransportCause.Timeout)),
            await FailAsync(provider, send: true).WaitAsync(Guard)
        );
    }

    [Fact]
    public async Task AClosedPortFailsAsWithoutTheRule()
    {
        // Reserve a local endpoint, then close it to provoke a real refusal.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        SmtpOptions settings = Settings(
            "127.0.0.1",
            Port(listener),
            SmtpSecurity.StartTls
        );
        listener.Stop();
        await using ServiceProvider byName = Provider(settings);
        await using ServiceProvider ruled = Provider(settings, options =>
            options.AllowAddress = IPAddress.IsLoopback
        );

        foreach (bool send in new[] { true, false })
        {
            (MailFailure Failure, MailFailureDiagnostics? Diagnostics) error =
                await FailAsync(ruled, send);
            Assert.Equal(
                (
                    MailFailure.Unavailable,
                    new(
                        MailTransportCause.Socket,
                        (int)SocketError.ConnectionRefused
                    )
                ),
                error
            );
            Assert.Equal(await FailAsync(byName, send), error);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ANameWithoutAnAddressStaysUnavailable(bool empty)
    {
        await using ServiceProvider provider = Provider(
            Settings(Name, 587, SmtpSecurity.StartTls),
            options =>
            {
                options.AllowAddress = IPAddress.IsLoopback;
                options.Resolve = empty
                    ? Answer()
                    : (_, _) =>
                        Task.FromException<IPAddress[]>(
                            new SocketException((int)SocketError.HostNotFound)
                        );
            }
        );

        foreach (bool send in new[] { true, false })
        {
            Assert.Equal(
                (
                    MailFailure.Unavailable,
                    new(
                        MailTransportCause.Socket,
                        (int)SocketError.HostNotFound
                    )
                ),
                await FailAsync(provider, send)
            );
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACallerThatCancelsStopsTheResolution(bool send)
    {
        using var stop = new CancellationTokenSource();
        await using ServiceProvider provider = Provider(
            Settings(Name, 587, SmtpSecurity.StartTls),
            options =>
            {
                options.AllowAddress = IPAddress.IsLoopback;
                options.Resolve = async (_, _) =>
                {
                    await stop.CancelAsync();
                    return await new TaskCompletionSource<IPAddress[]>().Task;
                };
            }
        );

        if (send)
        {
            MailSubmissionException met =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    RunAsync(provider, send, stop.Token).WaitAsync(Guard)
                );
            Assert.Equal(MailFailure.Unavailable, met.Failure);
            return;
        }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            RunAsync(provider, send, stop.Token).WaitAsync(Guard)
        );
    }

    [Fact]
    public async Task WithoutARuleNothingResolvesTheServerFirst()
    {
        await using var server = new MailTests.SmtpFixture(false);
        await using ServiceProvider provider = Provider(
            Settings(
                "127.0.0.1",
                server.Port,
                SmtpSecurity.UnencryptedLoopback
            ),
            options =>
                options.Resolve = (_, _) =>
                    throw new InvalidOperationException("Not asked.")
        );

        await RunAsync(provider, send: true);
        Assert.True(server.Body.Task.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task SystemMailDoesNotFollowTheRule()
    {
        await using var server = new MailTests.SmtpFixture(false);
        ServiceCollection services = Services(
            Settings("127.0.0.1", server.Port, SmtpSecurity.UnencryptedLoopback)
        );
        services.AddTasselliConnectedSmtp(options =>
            options.AllowAddress = _ => false
        );
        services.AddTasselliMail(options =>
        {
            options.Host = "127.0.0.1";
            options.Port = server.Port;
            options.Security = SmtpSecurity.UnencryptedLoopback;
        });
        await using ServiceProvider provider = services.BuildServiceProvider();

        await AssertRefusedAsync(provider);
        await provider
            .GetRequiredService<IMailTransport>()
            .SubmitAsync(Message());
        Assert.True(server.Body.Task.IsCompletedSuccessfully);
    }

    [Fact]
    public void TheRegistrationNeedsItsArguments()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new ServiceCollection().AddTasselliConnectedSmtp(null!)
        );
        Assert.Throws<ArgumentNullException>(() =>
            ConnectedSmtpRegistration.AddTasselliConnectedSmtp(null!, _ => { })
        );
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task LeaveBehindAsync(string mark)
    {
        var late = new TaskCompletionSource<IPAddress[]>();
        SmtpOptions settings = Settings(Name, 587, SmtpSecurity.StartTls);
        settings.TimeoutMilliseconds = 1000;
        await using ServiceProvider provider = Provider(settings, options =>
        {
            options.AllowAddress = IPAddress.IsLoopback;
            options.Resolve = (_, _) => late.Task;
        });
        await FailAsync(provider, send: true).WaitAsync(Guard);
        // The wait lets go of the resolution only after it has resumed this
        // method, and until then it would observe the failure itself.
        await Task.Delay(100);
        late.SetException(new InvalidOperationException(mark));
    }

    private static int Port(TcpListener listener) =>
        ((IPEndPoint)listener.LocalEndpoint).Port;

    private static Func<string, CancellationToken, Task<IPAddress[]>> Answer(
        params string[] addresses
    ) => (_, _) => Task.FromResult(addresses.Select(IPAddress.Parse).ToArray());

    private static SmtpOptions Settings(
        string host,
        int port,
        SmtpSecurity security
    ) =>
        new()
        {
            Host = host,
            Port = port,
            Security = security,
            // Only a test about the timeout may reach it on a loaded machine.
            TimeoutMilliseconds = 60_000,
        };

    private static ServiceCollection Services(SmtpOptions settings)
    {
        var authority = new MailAuthority { Smtp = new(settings) };
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.Smtp,
            Authentication = MailAuthentication.Anonymous,
            Capabilities =
                MailCapability.Send | MailCapability.VerifyConnection,
        };
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(authority);
        services.AddSingleton<ISmtpConnectionSettingsSource>(authority);
        return services;
    }

    private static ServiceProvider Provider(
        SmtpOptions settings,
        Action<ConnectedSmtpOptions>? configure = null
    )
    {
        ServiceCollection services = Services(settings);
        if (configure is null)
        {
            services.AddTasselliConnectedSmtp();
        }
        else
        {
            services.AddTasselliConnectedSmtp(configure);
        }
        return services.BuildServiceProvider();
    }

    private static OutgoingMail Message() =>
        new(
            "rule@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Body"
        );

    // Sends a mail, or checks the connection.
    private static Task RunAsync(
        ServiceProvider provider,
        bool send,
        CancellationToken cancellationToken = default
    ) =>
        send
            ? provider
                .GetRequiredService<IConnectedMailTransport>()
                .SubmitAsync("fixture", null, Message(), cancellationToken)
            : provider
                .GetRequiredService<IConnectedMailConnectionVerifier>()
                .VerifyAsync("fixture", null, cancellationToken);

    private static async Task<(
        MailFailure Failure,
        MailFailureDiagnostics? Diagnostics
    )> FailAsync(ServiceProvider provider, bool send)
    {
        Exception error = await Record.ExceptionAsync(() =>
            RunAsync(provider, send)
        ) ?? throw new InvalidOperationException("It did not fail.");
        Assert.Null(error.InnerException);
        return error switch
        {
            MailSubmissionException sending when send => (
                sending.Failure,
                sending.Diagnostics
            ),
            MailConnectionVerificationException checking when !send => (
                checking.Failure,
                checking.Diagnostics
            ),
            _ => throw error,
        };
    }

    private static async Task AssertRefusedAsync(ServiceProvider provider)
    {
        foreach (bool send in new[] { true, false })
        {
            Assert.Equal(
                (
                    MailFailure.InvalidConfiguration,
                    new(MailTransportCause.Configuration)
                ),
                await FailAsync(provider, send)
            );
        }
    }

    // Connects as a mail and a check do, and returns what the check of the
    // server's certificate found and the policy it ran with.
    private static async Task<(
        SslPolicyErrors Errors,
        X509ChainPolicy Policy
    )> HandshakeAsync(SmtpOptions settings, MailAddressRule? rule)
    {
        var transport = new SmtpMailTransport(
            Options.Create(settings),
            TimeProvider.System
        )
        {
            AddressRule = rule,
        };
        SslPolicyErrors errors = SslPolicyErrors.None;
        X509ChainPolicy? policy = null;
        using SmtpClient client = transport.CreateClient();
        client.ServerCertificateValidationCallback = (
            _,
            certificate,
            chain,
            found
        ) =>
        {
            errors = found;
            policy = chain!.ChainPolicy;
            return certificate is not null;
        };
        await transport.ConnectAsync(
            client,
            null,
            null,
            CancellationToken.None
        );
        return (errors, policy!);
    }

    private static X509Certificate2 CertificateWithoutItsIssuer(
        string issuerUrl
    )
    {
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            "CN=127.0.0.1",
            key,
            HashAlgorithmName.SHA256
        );
        request.CertificateExtensions.Add(
            new X509AuthorityInformationAccessExtension(null, [issuerUrl])
        );
        using X509Certificate2 signed = request.Create(
            new X500DistinguishedName(
                "CN=Tasselli Test " + Guid.NewGuid().ToString("N")
            ),
            X509SignatureGenerator.CreateForECDsa(issuerKey),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1),
            [1]
        );
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(key);
        // Through PKCS#12, as Windows cannot serve TLS with an ephemeral key.
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pkcs12),
            null
        );
    }

    // Linux and Windows ask the URL in the server's certificate for a missing
    // issuer unless the chain policy says no.
    private sealed class IssuerDownloadTheoryAttribute : TheoryAttribute
    {
        public IssuerDownloadTheoryAttribute()
        {
            if (OperatingSystem.IsMacOS())
            {
                Skip =
                    "macOS asks for no missing issuer, so this proves nothing there.";
            }
        }
    }
}
