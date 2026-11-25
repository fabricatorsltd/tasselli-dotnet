using Fabricators.Application.Security.Detection;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.AspNetCore;

// The webhook sink's services, added by AddWebhookSink after the name was
// registered. The options are read and validated here, so a bad endpoint or
// secret fails at registration. The sink owns its HttpClient: it does not
// come from IHttpClientFactory, so handlers a host adds to every factory
// client (resilience, service discovery, logging of URLs that may carry a
// token) are not in the path and a POST is never retried behind the
// dispatcher's back. It never follows redirects.
internal static class WebhookSinkHook
{
    public static void Add(
        SecurityAlertsBuilder builder,
        string name,
        Action<WebhookSinkOptions> configure
    )
    {
        var options = new WebhookSinkOptions();
        configure(options);
        var settings = WebhookSinkSettings.From(options);
        builder.Services.AddSingleton<ISecurityAlertSink>(
            services => new WebhookAlertSink(
                name,
                settings,
                CreateClient(settings),
                services.GetService<TimeProvider>() ?? TimeProvider.System
            )
        );
    }

    // The client owns the handler and disposes it.
#pragma warning disable CA2000
    internal static HttpClient CreateClient(WebhookSinkSettings settings) =>
        new(CreatePrimaryHandler(), disposeHandler: true)
        {
            Timeout = settings.Timeout,
        };
#pragma warning restore CA2000

    internal static HttpMessageHandler CreatePrimaryHandler() =>
        new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
}
