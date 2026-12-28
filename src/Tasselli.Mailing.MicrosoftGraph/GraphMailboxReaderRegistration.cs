using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

/// <summary>Trusted host configuration of the Graph reader; no connection can change it.</summary>
public sealed class GraphMailboxReaderOptions
{
    public Uri ServiceRoot { get; set; } =
        new("https://graph.microsoft.com/v1.0/");

    /// <summary>Accepts an http ServiceRoot on a loopback address, for tests.</summary>
    public bool AllowUnencryptedLoopback { get; set; }

    // A test counts the responses the reader has not closed.
    internal HttpMessageHandler Handler { get; set; } = GraphSendMail.Handler;

    internal bool IsValid() =>
        GraphServiceRoot.IsValid(ServiceRoot, AllowUnencryptedLoopback);
}

public static class GraphMailboxReaderRegistration
{
    /// <summary>
    /// Registers IMailboxReader for the connections of
    /// MailProvider.MicrosoftGraph. It needs an IMailAccessTokenSource and not
    /// AddTasselliGraphMail. The mailbox is never changed.
    /// </summary>
    public static IServiceCollection AddTasselliGraphMailboxReader(
        this IServiceCollection services,
        Action<GraphMailboxReaderOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddTasselliMailboxReader();
        services
            .AddOptions<GraphMailboxReaderOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid Microsoft Graph mailbox reader configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton<GraphMailboxClient>();
        services.AddTransient<IMailboxProviderReader, GraphMailboxReader>();
        return services;
    }
}
