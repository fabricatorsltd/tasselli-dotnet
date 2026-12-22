using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Services;

namespace Tasselli.Infrastructure.Mailing;

public static class MailTemplateVariantRegistration
{
    /// <summary>
    /// Registers the host's variant texts. With an ICacheService registered,
    /// such as the one of AddTasselliCache, the answers are cached. Fails when
    /// an IMailTemplateVariants is already registered.
    /// </summary>
    public static IServiceCollection AddTasselliMailTemplateVariants<T>(
        this IServiceCollection services
    )
        where T : class, IMailTemplateVariants =>
        services.AddTasselliMailTemplateVariants<T>(static _ => { });

    /// <summary>Registers the host's variant texts with settings, such as the cache switched off.</summary>
    public static IServiceCollection AddTasselliMailTemplateVariants<T>(
        this IServiceCollection services,
        Action<MailTemplateVariantOptions> configure
    )
        where T : class, IMailTemplateVariants
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (
            services.Any(service =>
                service.ServiceType == typeof(IMailTemplateVariants)
                && !service.IsKeyedService
            )
        )
        {
            throw new InvalidOperationException(
                "An IMailTemplateVariants is already registered."
            );
        }
        services
            .AddOptions<MailTemplateVariantOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid mail template variant configuration."
            )
            .ValidateOnStart();
        services.TryAddScoped<T>();
        services.AddScoped<IMailTemplateVariants>(
            provider => new CachedMailTemplateVariants(
                provider.GetRequiredService<T>(),
                provider.GetService<ICacheService>(),
                provider
                    .GetRequiredService<IOptions<MailTemplateVariantOptions>>()
                    .Value,
                provider.GetService<ILogger<CachedMailTemplateVariants>>()
            )
        );
        return services;
    }
}

internal sealed class CachedMailTemplateVariants(
    IMailTemplateVariants host,
    ICacheService? cache,
    MailTemplateVariantOptions options,
    ILogger<CachedMailTemplateVariants>? logger
) : IMailTemplateVariants
{
    private const string CachePrefix = "tasselli:mail-template-variant:";
    private const string Source = "the host's texts";

    public async Task<IReadOnlyList<MailTemplate>> ReadAsync(
        string appId,
        string key,
        IReadOnlyList<string> locales,
        MailTemplateVariant variant,
        CancellationToken cancellationToken
    )
    {
        if (cache is null || !options.Cache)
        {
            return await host.ReadAsync(
                appId,
                key,
                locales,
                variant,
                cancellationToken
            );
        }
        string entry = CacheKey(appId, key, locales, variant);
        using var reads = new MailTemplateCacheCalls(
            cache,
            logger,
            Source,
            cancellationToken
        );
        MailTemplate[]? cached = await reads.RunAsync(
            (service, token) =>
                service.GetOrDefaultAsync<MailTemplate[]>(entry, token)
        );
        if (
            cached is not null
            && MailTemplateVariantAnswer.IsValid(cached, appId, key, locales)
        )
        {
            return cached;
        }
        IReadOnlyList<MailTemplate> answer = await host.ReadAsync(
            appId,
            key,
            locales,
            variant,
            cancellationToken
        ) ?? throw MailTemplateVariantAnswer.Invalid();
        MailTemplate[] rows = [.. answer];
        if (!MailTemplateVariantAnswer.IsValid(rows, appId, key, locales))
        {
            throw MailTemplateVariantAnswer.Invalid();
        }
        if (!reads.Failed)
        {
            using var writes = new MailTemplateCacheCalls(
                cache,
                logger,
                Source,
                cancellationToken
            );
            await writes.RunAsync(
                async (service, token) =>
                {
                    await service.SetAsync(
                        entry,
                        rows,
                        options.CacheDuration,
                        token
                    );
                    return true;
                }
            );
        }
        return rows;
    }

    // Each part carries its length, so no two inputs give the same text.
    private static string CacheKey(
        string appId,
        string key,
        IReadOnlyList<string> locales,
        MailTemplateVariant variant
    )
    {
        var canonical = new StringBuilder();
        foreach (
            string part in (string[])[variant.Value, appId, key, .. locales]
        )
        {
            canonical.Append(
                CultureInfo.InvariantCulture,
                $"{part.Length}:{part}"
            );
        }
        return CachePrefix
            + Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString()))
            );
    }
}
