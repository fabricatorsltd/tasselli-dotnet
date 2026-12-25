using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal enum ExternalDestination
{
    Metadata,
    Keys,
    Token,
    UserInfo,
    Revocation,
}

internal sealed class ExternalProviderTransport : IDisposable
{
    private readonly Dictionary<
        (string Driver, ExternalDestination Role),
        HttpClient
    > _clients = [];

    public ExternalProviderTransport(ExternalLoginHost host)
        : this(host, driver =>
            ExternalHttpClientFactory.CreateNetworkHandler(
                NetworkPolicy(driver)
            )
        ) { }

    internal ExternalProviderTransport(
        ExternalLoginHost host,
        Func<ExternalProviderDriver, HttpMessageHandler> createHandler
    )
    {
        foreach (ExternalProviderDriver driver in host.Drivers.Values)
        {
            foreach (ExternalDestination role in Roles(driver))
            {
                if (Policy(driver, role).AllowedOrigins.IsDefaultOrEmpty)
                {
                    continue;
                }
                _clients.Add(
                    (driver.Id, role),
                    CreateClient(driver, role, createHandler)
                );
            }
        }
    }

    public void Dispose()
    {
        foreach (HttpClient client in _clients.Values)
        {
            client.Dispose();
        }
    }

    internal HttpClient Client(
        ExternalProviderDriver driver,
        ExternalDestination role
    ) =>
        _clients.TryGetValue((driver.Id, role), out HttpClient? client)
            ? client
            : throw ExternalLoginRules.Rejected();

    // Null when the driver lists no revocation origin.
    internal HttpClient? FindClient(
        ExternalProviderDriver driver,
        ExternalDestination role
    ) => _clients.GetValueOrDefault((driver.Id, role));

    private static IEnumerable<ExternalDestination> Roles(
        ExternalProviderDriver driver
    )
    {
        yield return ExternalDestination.Token;
        yield return ExternalDestination.Revocation;
        if (driver.Protocol == ExternalLoginProtocol.OpenIdConnect)
        {
            yield return ExternalDestination.Metadata;
            yield return ExternalDestination.Keys;
        }
        else
        {
            yield return ExternalDestination.UserInfo;
        }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "HttpClient owns and disposes the handler chain."
    )]
    private static HttpClient CreateClient(
        ExternalProviderDriver driver,
        ExternalDestination role,
        Func<ExternalProviderDriver, HttpMessageHandler> factory
    )
    {
        ExternalHttpClientPolicy policy = Policy(driver, role);
        HttpClient client = ExternalHttpClientFactory.Create(
            policy,
            new DestinationHandler(driver, role, factory(driver))
        );
        client.DefaultRequestHeaders.UserAgent.Add(
            new ProductInfoHeaderValue("Tasselli-ExternalLogin", "1.0")
        );
        client.DefaultRequestHeaders.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json")
        );
        return client;
    }

    private static ExternalHttpClientPolicy Policy(
        ExternalProviderDriver driver,
        ExternalDestination role = ExternalDestination.Metadata
    ) =>
        new()
        {
            AllowedOrigins = role switch
            {
                ExternalDestination.Metadata => driver.MetadataOrigins,
                ExternalDestination.Keys => driver.KeyOrigins,
                ExternalDestination.Token => driver.TokenOrigins,
                ExternalDestination.Revocation => driver.RevocationOrigins,
                _ => driver.UserInfoOrigins,
            },
            PinnedEndpoints = role switch
            {
                ExternalDestination.Token => driver.TokenEndpoints,
                ExternalDestination.Revocation => driver.RevocationEndpoints,
                _ => [],
            },
            AllowPrivateNetwork = driver.AllowPrivateNetwork,
        };

    private static ExternalHttpClientPolicy NetworkPolicy(
        ExternalProviderDriver driver
    ) =>
        new()
        {
            AllowedOrigins = driver.AuthorizationOrigins,
            AllowPrivateNetwork = driver.AllowPrivateNetwork,
        };

    private sealed class DestinationHandler(
        ExternalProviderDriver driver,
        ExternalDestination role,
        HttpMessageHandler inner
    ) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            if (
                role == ExternalDestination.Token
                    && driver.ClientAuthentication
                        == ExternalClientAuthentication.ClientSecretBasic
                || role == ExternalDestination.Revocation
                    && driver.RevocationAuthentication
                        == ExternalClientAuthentication.ClientSecretBasic
            )
            {
                if (
                    request.Method != HttpMethod.Post
                    || request.Content?.Headers.ContentType?.MediaType
                        != "application/x-www-form-urlencoded"
                    || request.Headers.Authorization is not null
                )
                {
                    throw ExternalLoginRules.Rejected();
                }

                using var reader = new FormReader(
                    await request.Content.ReadAsStringAsync(cancellationToken)
                );
                Dictionary<string, StringValues> form =
                    await reader.ReadFormAsync(cancellationToken);
                if (
                    !form.TryGetValue("client_id", out StringValues client)
                    || client.Count != 1
                    || !form.Remove("client_secret", out StringValues secret)
                    || secret.Count != 1
                )
                {
                    throw ExternalLoginRules.Rejected();
                }

                request.Headers.Authorization = new AuthenticationHeaderValue(
                    "Basic",
                    Convert.ToBase64String(
                        Encoding.ASCII.GetBytes(
                            WebUtility.UrlEncode(client.ToString())
                                + ":"
                                + WebUtility.UrlEncode(secret.ToString())
                        )
                    )
                );
                request.Content.Dispose();
                request.Content = new FormUrlEncodedContent(
                    form.Select(pair => new KeyValuePair<string, string>(
                        pair.Key,
                        pair.Value.ToString()
                    ))
                );
            }
            return await base.SendAsync(request, cancellationToken);
        }
    }
}

internal sealed class ExternalDocumentRetriever(
    ExternalProviderTransport transport,
    ExternalProviderDriver driver,
    Uri metadata
) : IDocumentRetriever
{
    public Task<string> GetDocumentAsync(
        string address,
        CancellationToken cancel
    ) =>
        transport
            .Client(
                driver,
                address == metadata.AbsoluteUri
                    ? ExternalDestination.Metadata
                    : ExternalDestination.Keys
            )
            .GetStringAsync(address, cancel);
}

internal sealed class ExternalConfigurationRetriever(
    ExternalProviderDefinition definition,
    ExternalProviderDriver driver,
    ExternalLoginTestRun? test = null
) : IConfigurationRetriever<OpenIdConnectConfiguration>
{
    private ExternalLoginTestRun? _test = test;

    public async Task<OpenIdConnectConfiguration> GetConfigurationAsync(
        string address,
        IDocumentRetriever retriever,
        CancellationToken cancel
    )
    {
        // Only the first read is a step of the test: a signature that does not
        // match makes the manager read again behind the request.
        ExternalLoginTestRun? run = Interlocked.Exchange(ref _test, null);
        run?.Step = ExternalLoginTestFailure.Discovery;
        OpenIdConnectConfiguration configuration =
            await OpenIdConnectConfigurationRetriever.GetAsync(
                address,
                retriever,
                cancel
            );
        if (configuration.Issuer != definition.Issuer.OriginalString)
        {
            // Without an issuer the address leads to some other document.
            if (!string.IsNullOrEmpty(configuration.Issuer))
            {
                run?.Step = ExternalLoginTestFailure.Issuer;
            }
            throw ExternalLoginRules.Rejected();
        }

        // A sign-in notices this later, at the ID token.
        if (run is not null && configuration.SigningKeys.Count == 0)
        {
            throw ExternalLoginRules.Rejected();
        }

        if (
            !ExternalLoginRules.Allowed(
                new Uri(configuration.AuthorizationEndpoint),
                driver.AuthorizationOrigins
            )
            || !ExternalLoginRules.Allowed(
                new Uri(configuration.TokenEndpoint),
                driver.TokenOrigins
            )
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        run?.Step = ExternalLoginTestFailure.Other;
        return configuration;
    }
}
