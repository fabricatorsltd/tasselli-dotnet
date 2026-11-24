using Fabricators.Application.Security.Detection;
using Fabricators.Detection.Sinks;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection;

// The mail sink's services, added by AddMailSink after the name was
// registered. The options are read and validated here, so a bad setting fails
// at registration.
internal static class MailSinkHook
{
    public static void Add(
        SecurityAlertsBuilder builder,
        string name,
        Action<MailSinkOptions> configure
    )
    {
        var options = new MailSinkOptions();
        configure(options);
        var settings = MailSinkSettings.From(options);
        builder.Services.AddSingleton<ISecurityAlertSink>(
            services => new MailAlertSink(
                name,
                settings,
                services.GetRequiredService<IServiceScopeFactory>(),
                services.GetService<TimeProvider>() ?? TimeProvider.System
            )
        );
    }
}
