using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

public sealed class SmtpTlsTests
{
    [Theory]
    [InlineData(SmtpSecurity.Tls, SmtpCertificateValidation.Strict)]
    [InlineData(
        SmtpSecurity.Tls,
        SmtpCertificateValidation.SkipRevocationCheck
    )]
    [InlineData(SmtpSecurity.StartTls, SmtpCertificateValidation.Strict)]
    [InlineData(
        SmtpSecurity.StartTls,
        SmtpCertificateValidation.SkipRevocationCheck
    )]
    public async Task StrictAndRevocationOnlyPoliciesRejectUntrustedCertificates(
        SmtpSecurity security,
        SmtpCertificateValidation validation
    )
    {
        await using var server = new TlsFixture(security);
        var transport = new SmtpMailTransport(
            Options.Create(Settings(server, security, validation)),
            TimeProvider.System
        );
        MailSubmissionException failure =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.Unavailable, failure.Failure);
        Assert.Equal(MailTransportCause.Tls, failure.Diagnostics!.Cause);
        Assert.Null(failure.InnerException);
        Assert.False(server.Body.Task.IsCompleted);
        Assert.False(server.Authentication.Task.IsCompleted);
        Assert.Equal(
            SmtpCertificateValidation.Strict,
            new SmtpOptions().CertificateValidation
        );
    }

    [Theory]
    [InlineData(SmtpSecurity.Tls)]
    [InlineData(SmtpSecurity.StartTls)]
    public async Task InsecureOptInSubmitsOverEncryptedConnectionAndReachesConnectedMail(
        SmtpSecurity security
    )
    {
        await using var server = new TlsFixture(security);
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.Smtp,
            Authentication = MailAuthentication.Password,
        };
        SmtpOptions options = Settings(
            server,
            security,
            SmtpCertificateValidation.InsecureAcceptAny
        );
        options.Username = "fixture@example.test";
        options.Password = "fixture-only-password";
        authority.Smtp = new(options);
        var transport = new ConnectedSmtpTransport(
            authority,
            authority,
            TimeProvider.System
        );
        MailSubmission submission = await transport.SubmitAsync(
            authority.Connection,
            Message()
        );
        Assert.Equal(Message().MessageId, submission.MessageId);
        Assert.Contains(
            "Body",
            await server.Body.Task.WaitAsync(TimeSpan.FromSeconds(5))
        );
        Assert.True(server.Encrypted);
        Assert.True(server.Authentication.Task.IsCompletedSuccessfully);
        // A separate connection retains strict defaults after the opt-in connection.
        await using var strict = new TlsFixture(security);
        MailSubmissionException failure =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                new SmtpMailTransport(
                    Options.Create(
                        Settings(
                            strict,
                            security,
                            SmtpCertificateValidation.Strict
                        )
                    ),
                    TimeProvider.System
                ).SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.Unavailable, failure.Failure);
        Assert.Null(failure.InnerException);
    }

    [Theory]
    [InlineData(SmtpSecurity.Tls, false)]
    [InlineData(SmtpSecurity.Tls, true)]
    [InlineData(SmtpSecurity.StartTls, true)]
    public async Task AServerThatGoesSilentIsATimeoutBeforeAndAfterTheHandshake(
        SmtpSecurity security,
        bool handshake
    )
    {
        await using var server = new TlsFixture(security, handshake);
        SmtpOptions options = Settings(
            server,
            security,
            SmtpCertificateValidation.InsecureAcceptAny
        );
        options.TimeoutMilliseconds = 1000;
        MailSubmissionException failure =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                new SmtpMailTransport(
                    Options.Create(options),
                    TimeProvider.System
                ).SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.Unavailable, failure.Failure);
        Assert.Equal(new(MailTransportCause.Timeout), failure.Diagnostics);
    }

    [Fact]
    public async Task InsecureCertificatePolicyDoesNotDowngradeRequiredStartTls()
    {
        await using var server = new MailTests.SmtpFixture(false);
        var options = new SmtpOptions
        {
            Host = "127.0.0.1",
            Port = server.Port,
            CertificateValidation = SmtpCertificateValidation.InsecureAcceptAny,
            TimeoutMilliseconds = 60_000,
        };
        var transport = new SmtpMailTransport(
            Options.Create(options),
            TimeProvider.System
        );
        MailSubmissionException failure =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.InvalidConfiguration, failure.Failure);
        Assert.Null(failure.InnerException);
        Assert.False(server.Body.Task.IsCompleted);
        Assert.False(server.Authentication.Task.IsCompleted);
    }

    [Fact]
    public void UnknownCertificatePolicyIsRejected()
    {
        var options = new SmtpOptions
        {
            Host = "smtp.example.test",
            CertificateValidation = (SmtpCertificateValidation)99,
        };
        Assert.False(options.IsValid());
    }

    private static SmtpOptions Settings(
        TlsFixture server,
        SmtpSecurity security,
        SmtpCertificateValidation validation
    ) =>
        new()
        {
            Host = "127.0.0.1",
            Port = server.Port,
            Security = security,
            CertificateValidation = validation,
            // Only a test about the timeout may reach it on a loaded machine.
            TimeoutMilliseconds = 60_000,
        };

    private static OutgoingMail Message() =>
        new(
            "tls@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "TLS",
            "Body"
        );

    internal sealed class TlsFixture : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new(
            TimeSpan.FromSeconds(60)
        );
        private readonly X509Certificate2 _certificate = Certificate();
        private readonly Task _completion;

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public bool Encrypted { get; private set; }

        // The name the client asked for in the handshake.
        public string? TargetHostName { get; private set; }
        public TaskCompletionSource<string> Body { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<string> Authentication { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        // Silent before the handshake with false, after it with true.
        public TlsFixture(
            SmtpSecurity security,
            bool? silentAfter = null,
            SslStreamCertificateContext? certificate = null
        )
        {
            _listener.Start();
            _completion = ServeAsync(security, silentAfter, certificate);
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            try
            {
                await _completion;
            }
            catch (OperationCanceledException)
                when (_stop.IsCancellationRequested) { }
            finally
            {
                _listener.Dispose();
                _certificate.Dispose();
                _stop.Dispose();
            }
        }

        private async Task ServeAsync(
            SmtpSecurity security,
            bool? silentAfter,
            SslStreamCertificateContext? certificate
        )
        {
            CancellationToken token = _stop.Token;
            using TcpClient connection = await _listener.AcceptTcpClientAsync(
                token
            );
            await using NetworkStream network = connection.GetStream();
            try
            {
                if (security == SmtpSecurity.StartTls)
                {
                    using var reader = new StreamReader(
                        network,
                        Encoding.ASCII,
                        leaveOpen: true
                    );
                    await using var writer = new StreamWriter(
                        network,
                        Encoding.ASCII,
                        leaveOpen: true
                    )
                    {
                        AutoFlush = true,
                        NewLine = "\r\n",
                    };
                    await writer.WriteLineAsync(
                        "220 fixture ESMTP".AsMemory(),
                        token
                    );
                    // A client that gave up has closed the connection.
                    if (await reader.ReadLineAsync(token) is not { } greeting)
                    {
                        return;
                    }
                    Assert.StartsWith("EHLO", greeting);
                    await writer.WriteLineAsync(
                        "250-fixture\r\n250 STARTTLS".AsMemory(),
                        token
                    );
                    if (await reader.ReadLineAsync(token) is not { } command)
                    {
                        return;
                    }
                    Assert.Equal("STARTTLS", command);
                    await writer.WriteLineAsync(
                        "220 begin TLS".AsMemory(),
                        token
                    );
                }
                await using var tls = new SslStream(
                    network,
                    leaveInnerStreamOpen: true
                );
                if (silentAfter == false)
                {
                    await Task.Delay(Timeout.Infinite, token);
                }
                await tls.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _certificate,
                        ServerCertificateContext = certificate,
                        CertificateRevocationCheckMode =
                            X509RevocationMode.NoCheck,
                    },
                    token
                );
                Encrypted = tls.IsEncrypted;
                TargetHostName = tls.TargetHostName;
                if (silentAfter == true)
                {
                    await Task.Delay(Timeout.Infinite, token);
                }
                await MailTests.ServeSessionAsync(
                    tls,
                    Body,
                    Authentication,
                    new ConcurrentQueue<string>(),
                    false,
                    false,
                    token,
                    sendGreeting: security == SmtpSecurity.Tls
                );
            }
            catch (System.Security.Authentication.AuthenticationException) { }
            catch (IOException) { }
        }

        private static X509Certificate2 Certificate()
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest(
                "CN=wrong-host.example.test",
                key,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            );
            using X509Certificate2 certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-2),
                DateTimeOffset.UtcNow.AddDays(-1)
            );
            return X509CertificateLoader.LoadPkcs12(
                certificate.Export(X509ContentType.Pkcs12),
                null
            );
        }
    }
}
