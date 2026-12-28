using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tasselli.Mailing.Google;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

// Options copied by hand: each copy has every option.
public sealed class MailOptionCopyTests
{
    [Fact]
    public void AGraphTokenSourceKeepsEveryOption()
    {
        using X509Certificate2 certificate =
            GraphApplicationTokenTests.Certificate();
        // A certificate and a secret exclude each other.
        GraphApplicationTokenOptions signed = Options();
        signed.ClientCertificate = certificate;
        signed.AssertionAlgorithm = GraphClientAssertionAlgorithm.Rs256;
        GraphApplicationTokenOptions secret = Options();
        secret.ClientSecret = "secret";

        using var first = new GraphApplicationTokenSource(
            signed,
            TimeProvider.System
        );
        using var second = new GraphApplicationTokenSource(
            secret,
            TimeProvider.System
        );

        OptionCopies.AssertComplete(
            signed,
            Kept(first),
            nameof(GraphApplicationTokenOptions.ClientSecret)
        );
        OptionCopies.AssertComplete(
            secret,
            Kept(second),
            nameof(GraphApplicationTokenOptions.ClientCertificate),
            nameof(GraphApplicationTokenOptions.AssertionAlgorithm)
        );

        static GraphApplicationTokenOptions Options() =>
            new()
            {
                Authority = new Uri("http://127.0.0.1:8080"),
                AllowUnencryptedLoopback = true,
                TenantId = "11111111-1111-1111-1111-111111111111",
                ClientId = "22222222-2222-2222-2222-222222222222",
                TimeoutMilliseconds = 1234,
                RefreshBeforeExpiry = TimeSpan.FromMinutes(7),
            };
    }

    [Fact]
    public void AGraphConnectionTokenUsesEveryOptionOfTheHost()
    {
        var host = new GraphConnectionTokenOptions
        {
            Authority = new Uri("http://127.0.0.1:8080"),
            AllowUnencryptedLoopback = true,
            TimeoutMilliseconds = 1234,
            RefreshBeforeExpiry = TimeSpan.FromMinutes(7),
        };
        using var credential = GraphApplicationCredential.FromSecret(
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
            "secret"
        );

        // The size of the cache is not an option of one token.
        OptionCopies.AssertComplete(
            host,
            credential.ToOptions(host),
            nameof(GraphConnectionTokenOptions.MaximumConnections)
        );
    }

    [Fact]
    public void AGoogleTokenSourceKeepsEveryOption()
    {
        using var key = RSA.Create(2048);
        var options = new GoogleServiceAccountOptions
        {
            TokenEndpoint = new Uri("http://127.0.0.1:8080/token"),
            AllowUnencryptedLoopback = true,
            ClientEmail = "mailer@project.example.test",
            PrivateKeyPem = key.ExportPkcs8PrivateKeyPem(),
            PrivateKeyId = "key1",
            TimeoutMilliseconds = 1234,
            RefreshBeforeExpiry = TimeSpan.FromMinutes(7),
        };

        using var source = new GoogleServiceAccountTokenSource(
            options,
            "sender@example.test",
            TimeProvider.System
        );

        OptionCopies.AssertComplete(options, Kept(source));
    }

    private static object Kept(object source) =>
        source
            .GetType()
            .GetField(
                "_options",
                BindingFlags.NonPublic | BindingFlags.Instance
            )!
            .GetValue(source)!;
}
