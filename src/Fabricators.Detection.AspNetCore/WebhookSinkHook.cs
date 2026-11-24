using Fabricators.Application.Security.Detection;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.AspNetCore;

// The webhook sink's services, added by AddWebhookSink after the name was
// registered. The options are read and validated here, so a bad endpoint or
// secret fails at registration. The named HttpClient never follows
// redirects, and its request logging is removed because the endpoint URL may
// carry a token.
internal static class WebhookSinkHook
{
    public static string ClientName(string sinkName) =>
        "Fabricators.Detection.Webhook." + sinkName;

    public static void Add(
        SecurityAlertsBuilder builder,
        string name,
        Action<WebhookSinkOptions> configure
    )
    {
        var options = new WebhookSinkOptions();
        configure(options);
        var settings = WebhookSinkSettings.From(options);
        string client = ClientName(name);
        builder
            .Services.AddHttpClient(client, http =>
                http.Timeout = settings.Timeout
            )
            .ConfigurePrimaryHttpMessageHandler(CreatePrimaryHandler)
            .RemoveAllLoggers();
        builder.Services.AddSingleton<ISecurityAlertSink>(
            services => new WebhookAlertSink(
                name,
                settings,
                services.GetRequiredService<IHttpClientFactory>(),
                client,
                services.GetService<TimeProvider>() ?? TimeProvider.System
            )
        );
    }

    internal static HttpMessageHandler CreatePrimaryHandler() =>
        new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
}
