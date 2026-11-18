using System.Net;
using System.Text;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;

namespace Fabricators.Integrations.Tests;

public sealed class RuntimeExternalTransportTests
{
    [Fact]
    public async Task BasicCredentialsUseFormEncodingAndNeverRemainInBody()
    {
        var driver = new ExternalProviderDriver(
            "oauth",
            ExternalLoginProtocol.OAuth2
        )
        {
            TokenOrigins = [new Uri("https://token.example.test")],
            ClientAuthentication =
                ExternalClientAuthentication.ClientSecretBasic,
        };
        using var host = new ExternalLoginHost(
            new(new Uri("https://app.example.test")),
            [driver],
            new EphemeralDataProtectionProvider()
        );
        string? authorization = null,
            body = null;
        using var transport = new ExternalProviderTransport(
            host,
            _ => new InspectHandler(async request =>
            {
                authorization = request.Headers.Authorization?.Parameter;
                body = await request.Content!.ReadAsStringAsync();
                return new(HttpStatusCode.OK)
                {
                    Content = new StringContent("{}"),
                };
            })
        );
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "https://token.example.test/exchange"
        )
        {
            Content = new FormUrlEncodedContent(
                new Dictionary<string, string>
                {
                    ["client_id"] = "client id:+",
                    ["client_secret"] = "secret +:%é",
                    ["grant_type"] = "authorization_code",
                    ["code"] = "one-use-code",
                }
            ),
        };
        using HttpResponseMessage response = await transport
            .Client(driver, ExternalDestination.Token)
            .SendAsync(request);
        Assert.Equal(
            "client+id%3A%2B:secret+%2B%3A%25%C3%A9",
            Encoding.ASCII.GetString(Convert.FromBase64String(authorization!))
        );
        Assert.DoesNotContain("client_secret", body);
        Assert.DoesNotContain("secret", body);
        Assert.Contains("one-use-code", body);
    }

    [Theory]
    [InlineData("https://metadata.example.test/token")]
    [InlineData("http://token.example.test/token")]
    [InlineData("https://user:secret@token.example.test/token")]
    public async Task TokenClientRejectsDestinationBeforeSendingCredentials(
        string address
    )
    {
        var driver = new ExternalProviderDriver(
            "oauth",
            ExternalLoginProtocol.OAuth2
        )
        {
            TokenOrigins = [new Uri("https://token.example.test")],
            MetadataOrigins = [new Uri("https://metadata.example.test")],
        };
        using var host = new ExternalLoginHost(
            new(new Uri("https://app.example.test")),
            [driver],
            new EphemeralDataProtectionProvider()
        );
        int requests = 0;
        using var transport = new ExternalProviderTransport(
            host,
            _ => new InspectHandler(_ =>
            {
                requests++;
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.OK)
                );
            })
        );
        using var request = new HttpRequestMessage(HttpMethod.Post, address)
        {
            Content = new StringContent("private-client-secret"),
        };
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            transport
                .Client(driver, ExternalDestination.Token)
                .SendAsync(request)
        );
        Assert.Equal(0, requests);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RedirectOrOversizedProviderResponseFailsClosed(
        bool oversized
    )
    {
        var driver = new ExternalProviderDriver(
            "oauth",
            ExternalLoginProtocol.OAuth2
        )
        {
            UserInfoOrigins = [new Uri("https://api.example.test")],
        };
        using var host = new ExternalLoginHost(
            new(new Uri("https://app.example.test")),
            [driver],
            new EphemeralDataProtectionProvider()
        );
        using var transport = new ExternalProviderTransport(
            host,
            _ => new InspectHandler(_ =>
                Task.FromResult(
                    new HttpResponseMessage(
                        oversized ? HttpStatusCode.OK : HttpStatusCode.Redirect
                    )
                    {
                        Content = new StringContent(
                            oversized ? new string('x', 1_048_577) : ""
                        ),
                    }
                )
            )
        );
        await Assert.ThrowsAnyAsync<Exception>(() =>
            transport
                .Client(driver, ExternalDestination.UserInfo)
                .GetAsync("https://api.example.test/user")
        );
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.10.0.1")]
    [InlineData("172.16.0.1")]
    [InlineData("192.168.1.1")]
    [InlineData("169.254.169.254")]
    [InlineData("100.64.0.1")]
    [InlineData("::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("fd00::1")]
    [InlineData("fe80::1")]
    [InlineData("64:ff9b::7f00:1")]
    public void PrivateAndMappedMetadataDestinationsAreNotPublic(
        string address
    ) =>
        Assert.False(
            ExternalProviderTransport.PublicAddress(IPAddress.Parse(address))
        );

    [Theory]
    [InlineData("1.1.1.1")]
    [InlineData("2606:4700:4700::1111")]
    public void OrdinaryPublicDestinationsRemainAvailable(string address) =>
        Assert.True(
            ExternalProviderTransport.PublicAddress(IPAddress.Parse(address))
        );

    private sealed class InspectHandler(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> send
    ) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        ) => send(request);
    }
}
