using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Mailing;

public static class MailOutboxRegistration
{
    /// <summary>
    /// Registers the outbox writer, IMailOutbox, the delivery log, the preview
    /// reader and the default renderer and classifier. The host maps the
    /// records in TContext, registers an IBinarySecretProtector and generates
    /// the migrations.
    /// </summary>
    public static IServiceCollection AddTasselliMailOutbox<TContext>(
        this IServiceCollection services,
        Action<MailOutboxOptions> configure,
        Action<MailPreviewOptions>? configurePreviews = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<MailOutboxOptions>()
            .Configure(configure)
            .Validate<IOptions<MailAttachmentOptions>>(
                (options, attachments) =>
                    options.IsValid(attachments.Value.SourceTimeout),
                "Invalid mail outbox configuration."
            )
            .ValidateOnStart();
        services.AddOptions<MailAttachmentOptions>();
        services.TryAddSingleton(provider =>
            MailAttachmentPolicy.From(
                provider
                    .GetRequiredService<IOptions<MailAttachmentOptions>>()
                    .Value,
                provider.GetRequiredService<TimeProvider>()
            )
        );
        services
            .AddOptions<MailPreviewOptions>()
            .Configure(options => configurePreviews?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid mail preview configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IMailOutboxWriter, EfMailOutboxWriter>();
        services.TryAddSingleton<IMailOutbox, EfMailOutbox<TContext>>();
        services.TryAddSingleton<
            IMailDeliveryLog,
            EfMailDeliveryLog<TContext>
        >();
        services.TryAddSingleton<
            IMailPreviewReader,
            EfMailPreviewStore<TContext>
        >();
        services.TryAddSingleton<IMailFailureClassifier>(
            provider => new DefaultMailFailureClassifier(
                provider.GetRequiredService<IOptions<MailOutboxOptions>>().Value
            )
        );
        services.TryAddScoped<
            IMailOutboxRenderer,
            TemplateMailOutboxRenderer
        >();
        return services;
    }

    /// <summary>
    /// Registers the hosted dispatcher and requires MailOutboxOptions.DefaultFrom.
    /// API-only hosts that only enqueue leave it out.
    /// </summary>
    public static IServiceCollection AddTasselliMailOutboxDispatcher<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<MailOutboxOptions>()
            .Validate<IOptions<MailAttachmentOptions>>(
                (options, attachments) =>
                    options.IsValidForDispatch(attachments.Value.SourceTimeout),
                "The mail outbox dispatcher needs a valid DefaultFrom."
            )
            .ValidateOnStart();
        services.AddSingleton(new MailDispatcherKind(false));
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                MailDispatcherStartCheck
            >()
        );
        services.TryAddSingleton<MailOutboxDispatcher<TContext>>();
        services.AddSingleton<IHostedService>(provider =>
            provider.GetRequiredService<MailOutboxDispatcher<TContext>>()
        );
        return services;
    }
}
