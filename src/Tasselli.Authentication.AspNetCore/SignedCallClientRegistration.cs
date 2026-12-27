using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Who this service is when it calls another one.</summary>
public sealed class SignedCallSignerOptions
{
    internal const string Rule =
        "The signer of signed calls needs a Name of 1 to 64 characters of A-Z a-z 0-9 . _ -, a KeyFile and an Authority of 128 characters at most.";

    /// <summary>The name of this service, which its receivers have in Callers. It is part of every call, so choose one that stays: 1 to 64 characters of A-Z a-z 0-9 . _ -</summary>
    public string Name { get; set; } = "";

    /// <summary>The path of the private key: a PEM file with one P-256 key. It is read again every minute.</summary>
    public string KeyFile { get; set; } = "";

    /// <summary>The authority of the people that this service signs for, as in AuthenticationSubject. It is not sent: write the same one at each receiver.</summary>
    public string Authority { get; set; } = "";

    internal bool IsValid() =>
        SignedCallFormat.IsName(Name)
        && !string.IsNullOrWhiteSpace(KeyFile)
        && !string.IsNullOrWhiteSpace(Authority)
        && Authority.Length <= 128;
}

/// <summary>A service that is called with signed calls.</summary>
public sealed class SignedCallClientOptions
{
    internal const string Rule =
        "A signed call client needs a Receiver of 1 to 64 characters of A-Z a-z 0-9 . _ -, an absolute https BaseAddress and a TrustedRootsFile that is a path or null.";

    /// <summary>The Name of the receiver. It is signed, so each environment needs its own.</summary>
    public string Receiver { get; set; } = "";

    /// <summary>The https address of the receiver. The client sends to its scheme, host and port only.</summary>
    public Uri? BaseAddress { get; set; }

    /// <summary>The path of a PEM file with the root certificates that replace those of the system for this client. It is read again every minute. Null, the default, trusts the system roots.</summary>
    public string? TrustedRootsFile { get; set; }

    // An empty path is a value that failed to bind, never the system roots.
    internal bool IsValid() =>
        SignedCallFormat.IsName(Receiver)
        && BaseAddress is { IsAbsoluteUri: true } address
        && address.Scheme == Uri.UriSchemeHttps
        && (
            TrustedRootsFile is null
            || !string.IsNullOrWhiteSpace(TrustedRootsFile)
        );
}

/// <summary>Registers the calling side of signed calls between services.</summary>
public static class SignedCallClientRegistration
{
    /// <summary>
    /// Gives this service the name and the private key with which it signs its
    /// calls to other services. The start stops for options or a key file with
    /// a fault. Each service that it calls needs an AddTasselliSignedCallClient.
    /// </summary>
    public static IServiceCollection AddTasselliSignedCallSigner(
        this IServiceCollection services,
        Action<SignedCallSignerOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<SignedCallSignerOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                SignedCallSignerOptions.Rule
            )
            .ValidateOnStart();
        services.TryAddSingleton<SignedCallSignerMark>();
        AddCaller(services);
        return services;
    }

    /// <summary>
    /// Adds the named client of IHttpClientFactory for one receiver. It signs
    /// each attempt of a request for the person of SignFor, follows no
    /// redirect, sends no cookie and uses no proxy. It throws
    /// InvalidOperationException and sends nothing for a request without a
    /// person, with a body, to another address or with a Host, Authorization or
    /// Cookie header, and SignedCallException for a 401 or a redirect. The start
    /// stops without AddTasselliSignedCallSigner, and for options or a roots
    /// file with a fault. Handlers that the host adds run before the signature;
    /// a primary handler of the host is not used.
    /// </summary>
    public static IHttpClientBuilder AddTasselliSignedCallClient(
        this IServiceCollection services,
        string name,
        Action<SignedCallClientOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<SignedCallClientOptions>(name)
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                SignedCallClientOptions.Rule
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(SignedCallSignerMark)),
                "Call AddTasselliSignedCallSigner with AddTasselliSignedCallClient."
            )
            .ValidateOnStart();
        services.AddSingleton(new SignedCallClientName(name));
        AddCaller(services);
        // After every configure step, so the host cannot replace it by chance.
        services.PostConfigure<HttpClientFactoryOptions>(name, options =>
            options.HttpMessageHandlerBuilderActions.Add(builder =>
                builder.PrimaryHandler = builder
                    .Services.GetRequiredService<SignedCallCaller>()
                    .CreateHandler(name)
            )
        );
        return services.AddHttpClient(name, (provider, client) =>
            client.BaseAddress = provider
                .GetRequiredService<SignedCallCaller>()
                .AddressOf(name)
        );
    }

    // One reader for the key and the roots of every client, so that one log
    // entry shows everything in use.
    private static void AddCaller(IServiceCollection services)
    {
        if (services.Any(item => item.ServiceType == typeof(SignedCallCaller)))
        {
            return;
        }
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<SignedCallCaller>();
        services.AddSingleton<IHostedService>(provider =>
        {
            SignedCallCaller caller =
                provider.GetRequiredService<SignedCallCaller>();
            caller.WarnOfSharedNames();
            return SignedCallFileWatch.From(provider, caller.Files);
        });
    }
}

// The name of each client that the host added.
internal sealed record SignedCallClientName(string Name);

internal sealed class SignedCallSignerMark;

// The signer and the clients of the host, with one instance of each file.
internal sealed class SignedCallCaller
{
    private readonly Dictionary<string, Client> _clients;
    private readonly SignedCallSigner _signer;
    private readonly ILogger<SignedCallCaller> _logger;

    public IReadOnlyList<SignedCallFile> Files { get; }

    public SignedCallCaller(
        IEnumerable<SignedCallClientName> names,
        IOptionsMonitor<SignedCallClientOptions> clients,
        IOptions<SignedCallSignerOptions> signer,
        TimeProvider time,
        ILogger<SignedCallCaller> logger
    )
    {
        // Before the signer, so that a host without one is told to add it.
        _clients = names
            .Select(item => item.Name)
            .Distinct()
            .ToDictionary(
                name => name,
                name => new Client(name, clients.Get(name))
            );
        _signer = new(signer.Value, time);
        _logger = logger;
        Files =
        [
            _signer.File,
            .. _clients
                .Values.Select(client => client.Roots)
                .OfType<SignedCallRootsFile>(),
        ];
    }

    public Uri AddressOf(string name) => _clients[name].Options.BaseAddress!;

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The returned handler owns and disposes the inner one."
    )]
    public SignedCallClientHandler CreateHandler(string name)
    {
        Client client = _clients[name];
        return new(
            _signer,
            client.Options,
            new SignedCallTransport(client.Roots)
        );
    }

    // When two environments have one name, each accepts the calls for the
    // other.
    public void WarnOfSharedNames()
    {
        foreach (
            IGrouping<string, Client> shared in _clients.Values.GroupBy(
                client => client.Options.Receiver
            )
        )
        {
            if (
                shared
                    .Select(client =>
                        client.Options.BaseAddress!.GetLeftPart(
                            UriPartial.Authority
                        )
                    )
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Count() > 1
            )
            {
                SignedCallClientLog.SharedName(
                    _logger,
                    shared.Key,
                    string.Join(", ", shared.Select(client => client.Name))
                );
            }
        }
    }

    private sealed class Client(string name, SignedCallClientOptions options)
    {
        public string Name => name;

        public SignedCallClientOptions Options => options;

        public SignedCallRootsFile? Roots { get; } =
            options.TrustedRootsFile is { } path ? new(name, path) : null;
    }
}

internal static partial class SignedCallClientLog
{
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The signed call clients {Clients} have different addresses and the same receiver name '{Receiver}'. Each of these receivers accepts the calls for the other: give each environment a name of its own."
    )]
    internal static partial void SharedName(
        ILogger logger,
        string receiver,
        string clients
    );
}
