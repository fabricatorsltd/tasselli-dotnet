using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Fabricators.Authentication.OpenIdConnect;

internal enum ExternalDestination
{
    Metadata,
    Keys,
    Token,
    UserInfo,
}

internal sealed class ExternalProviderTransport : IDisposable
{
    private readonly Dictionary<
        (string Driver, ExternalDestination Role),
        HttpClient
    > _clients = [];

    public ExternalProviderTransport(ExternalLoginHost host)
        : this(host, CreateHandler) { }

    internal ExternalProviderTransport(
        ExternalLoginHost host,
        Func<ExternalProviderDriver, HttpMessageHandler> createHandler
    )
    {
        foreach (ExternalProviderDriver driver in host.Drivers.Values)
        {
            foreach (
                ExternalDestination role in Enum.GetValues<ExternalDestination>()
            )
            {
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
    ) => _clients[(driver.Id, role)];

    internal static bool PublicAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        byte[] b = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return b[0] is not (0 or 10 or 127)
                && b[0] < 224
                && !(b[0] == 169 && b[1] == 254)
                && !(b[0] == 172 && b[1] is >= 16 and <= 31)
                && !(b[0] == 192 && b[1] == 168)
                && !(b[0] == 100 && b[1] is >= 64 and <= 127)
                && !(b[0] == 198 && b[1] is 18 or 19);
        }
        // Permit only IPv6 global unicast; embedded/transition addresses fail closed.
        return b[0] is >= 0x20 and <= 0x3f
            && !(b[0] == 0x20 && b[1] == 0x02)
            && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "HttpClient owns and disposes its delegating handler and inner transport."
    )]
    private static HttpClient CreateClient(
        ExternalProviderDriver driver,
        ExternalDestination role,
        Func<ExternalProviderDriver, HttpMessageHandler> factory
    ) =>
        new(new DestinationHandler(driver, role, factory(driver)))
        {
            Timeout = TimeSpan.FromSeconds(15),
            MaxResponseContentBufferSize = 1_048_576,
            DefaultRequestHeaders =
            {
                UserAgent =
                {
                    new ProductInfoHeaderValue(
                        "Foundation-ExternalLogin",
                        "1.0"
                    ),
                },
                Accept =
                {
                    new MediaTypeWithQualityHeaderValue("application/json"),
                },
            },
        };

    private static HttpMessageHandler CreateHandler(
        ExternalProviderDriver driver
    ) =>
        new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            MaxResponseHeadersLength = 32,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            ConnectCallback = async (context, ct) =>
            {
                IPAddress[] addresses = await Dns.GetHostAddressesAsync(
                    context.DnsEndPoint.Host,
                    ct
                );
                if (
                    addresses.Length == 0
                    || !driver.AllowPrivateNetwork
                        && addresses.Any(a => !PublicAddress(a))
                )
                {
                    throw ExternalLoginRules.Rejected();
                }

                foreach (IPAddress address in addresses)
                {
                    var socket = new Socket(
                        address.AddressFamily,
                        SocketType.Stream,
                        ProtocolType.Tcp
                    );
                    try
                    {
                        await socket.ConnectAsync(
                            new IPEndPoint(address, context.DnsEndPoint.Port),
                            ct
                        );
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (SocketException)
                    {
                        socket.Dispose();
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                }
                throw ExternalLoginRules.Rejected();
            },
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
            ImmutableArray<Uri> allowed = role switch
            {
                ExternalDestination.Metadata => driver.MetadataOrigins,
                ExternalDestination.Keys => driver.KeyOrigins,
                ExternalDestination.Token => driver.TokenOrigins,
                _ => driver.UserInfoOrigins,
            };
            if (!ExternalLoginRules.Allowed(request.RequestUri, allowed))
            {
                throw ExternalLoginRules.Rejected();
            }

            if (
                role == ExternalDestination.Token
                && driver.ClientAuthentication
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
            HttpResponseMessage response = await base.SendAsync(
                request,
                cancellationToken
            );
            try
            {
                if ((int)response.StatusCode is >= 300 and < 400)
                {
                    throw ExternalLoginRules.Rejected();
                }

                await response.Content.LoadIntoBufferAsync(
                    1_048_576,
                    cancellationToken
                );
                return response;
            }
            catch
            {
                response.Dispose();
                throw;
            }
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
    ExternalProviderDriver driver
) : IConfigurationRetriever<OpenIdConnectConfiguration>
{
    public async Task<OpenIdConnectConfiguration> GetConfigurationAsync(
        string address,
        IDocumentRetriever retriever,
        CancellationToken cancel
    )
    {
        OpenIdConnectConfiguration configuration =
            await OpenIdConnectConfigurationRetriever.GetAsync(
                address,
                retriever,
                cancel
            );
        if (
            configuration.Issuer != definition.Issuer.OriginalString
            || !ExternalLoginRules.Allowed(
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

        return configuration;
    }
}
