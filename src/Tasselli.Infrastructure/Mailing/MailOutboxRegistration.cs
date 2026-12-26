using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Mailing;

public static class MailOutboxRegistration
{
    // Every class that protects or reads outbox and preview payloads takes
    // its protector with this key. The public ones fall back to the registered
    // one, for a host that registers them by hand.
    internal const string ProtectorKey = "tasselli.mail.outbox";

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
        services.TryAddMailOutboxProtector();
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
        services.TryAddMailRecovery<TContext>();
        return services;
    }

    /// <summary>
    /// Gives the mail outbox its own protector, such as one over a separate key
    /// ring: the writer, the dispatchers, IMailOutbox, the previews and the mail
    /// erasure use it, and every other module keeps the registered
    /// IBinarySecretProtector. Drain the outbox first: what another protector
    /// wrote becomes unreadable. Every process that writes, sends, previews or
    /// erases mail must register the same one. Its place among the other
    /// registrations does not matter; the last call wins.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="create">Creates the protector once per container.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliMailOutboxProtector(
        this IServiceCollection services,
        Func<IServiceProvider, IBinarySecretProtector> create
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(create);
        return services.AddKeyedSingleton<IBinarySecretProtector>(
            ProtectorKey,
            (provider, _) =>
                create(provider)
                ?? throw new InvalidOperationException(
                    "The mail outbox protector factory returned null."
                )
        );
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
        services.TryAddMailOutboxProtector();
        services.AddSingleton(new MailDispatcherKind(false));
        services.AddMailRecoveryWorker(
            "AddTasselliMailOutboxDispatcher",
            Open<TContext>
        );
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

    // Tells the recovery where a dispatcher takes its mail from: its context
    // does not have to be the one of AddTasselliMailOutbox, whose step holds it.
    internal static void AddMailRecoveryWorker(
        this IServiceCollection services,
        string name,
        Func<
            IServiceProvider,
            Func<CancellationToken, ValueTask<DbContext>>
        > open
    ) =>
        services.AddSingleton(
            new RecoveryWorker(
                name,
                MailRecovery.StepName,
                async (provider, token) =>
                {
                    await using DbContext context = await open(provider)(token);
                    return context
                        .Model.FindEntityType(typeof(MailOutboxRecord))
                        ?.GetSchemaQualifiedTableName();
                }
            )
        );

    // Without a protector of its own, the outbox uses the registered one.
    internal static void TryAddMailOutboxProtector(
        this IServiceCollection services
    ) =>
        services.TryAddKeyedSingleton<
            IBinarySecretProtector,
            RegisteredProtector
        >(ProtectorKey);

    private static void TryAddMailRecovery<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, MailKeysRecovery>(
                provider =>
                {
                    Func<CancellationToken, ValueTask<DbContext>> open =
                        Open<TContext>(provider);
                    return new MailKeysRecovery(open, () =>
                        new MailOutboxStore(
                            open,
                            provider.GetRequiredService<IMailOutboxWriter>(),
                            provider.GetRequiredService<
                                IOptions<MailOutboxOptions>
                            >(),
                            provider.GetRequiredKeyedService<IBinarySecretProtector>(
                                ProtectorKey
                            ),
                            provider.GetRequiredService<TimeProvider>()
                        )
                    );
                }
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, MailRecovery>(
                provider => new MailRecovery(
                    Open<TContext>(provider),
                    provider.GetRequiredService<TimeProvider>()
                )
            )
        );
    }

    private static Func<CancellationToken, ValueTask<DbContext>> Open<TContext>(
        IServiceProvider provider
    )
        where TContext : DbContext =>
        async token =>
            await provider
                .GetRequiredService<IDbContextFactory<TContext>>()
                .CreateDbContextAsync(token);

    private sealed class RegisteredProtector(IBinarySecretProtector protector)
        : IBinarySecretProtector
    {
        public byte[] Protect(
            SecretProtectionScope scope,
            ReadOnlySpan<byte> plaintext,
            int maximumPlaintextBytes
        ) => protector.Protect(scope, plaintext, maximumPlaintextBytes);

        public byte[] Unprotect(
            SecretProtectionScope scope,
            byte[] ciphertext,
            int maximumPlaintextBytes
        ) => protector.Unprotect(scope, ciphertext, maximumPlaintextBytes);
    }
}
