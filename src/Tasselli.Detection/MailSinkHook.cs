using Fabricators.Application.Mailing;
using Fabricators.Application.Security.Detection;
using Fabricators.Detection.Sinks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Fabricators.Detection;

// The mail sink's services, added by AddMailSink after the name was
// registered. The options are read and validated here, so a bad setting fails
// at registration, and a start check fails the host when no IMailTransport is
// registered.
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
        builder.Services.AddSingleton<IHostedService>(
            services => new MailSinkStartCheck(
                name,
                services.GetRequiredService<IServiceScopeFactory>()
            )
        );
    }
}

// Fails the host start when the mail sink has no IMailTransport to use.
internal sealed class MailSinkStartCheck(
    string name,
    IServiceScopeFactory scopes
) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        using IServiceScope scope = scopes.CreateScope();
        if (scope.ServiceProvider.GetService<IMailTransport>() is null)
        {
            throw new InvalidOperationException(
                "The mail alert sink '"
                    + name
                    + "' needs an IMailTransport; register one of AddFabricatorsMail, AddFoundationGraphSystemMail or AddFoundationGoogleSystemMail."
            );
        }
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;
}
