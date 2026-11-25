using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.AspNetCore;

public static class RequestZoneJsonRegistration
{
    /// <summary>
    /// Explicit HTTP-only DateTimeOffset output conversion using the presentation
    /// already resolved by UseTasselliPresentation. Missing request/middleware
    /// throws; durable/background serializers must choose their own policy.
    /// Number parsing is preserved unless configure opts into ConfigureNumbers.
    /// Register after other Tasselli runtime JSON defaults.
    /// </summary>
    public static IServiceCollection AddTasselliRequestZoneJson(
        this IServiceCollection services,
        Action<JsonTimeOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        var time = new JsonTimeOptions { ConfigureNumbers = false };
        configure?.Invoke(time);
        if (
            !time.ConfigureTimestamps
            || time.NormalizeOutputToUtc
            || time.OutputZone is not null
        )
        {
            throw new ArgumentException(
                "Request-zone JSON requires timestamp output conversion only."
            );
        }
        bool configureNumbers = time.ConfigureNumbers;
        System.Text.Json.Serialization.JsonNumberHandling numberHandling =
            time.NumberHandling;
        services.AddHttpContextAccessor();
        services.AddOptions<Microsoft.AspNetCore.Http.Json.JsonOptions>();
        services.AddSingleton<
            IConfigureOptions<Microsoft.AspNetCore.Http.Json.JsonOptions>
        >(
            provider => new ConfigureOptions<Microsoft.AspNetCore.Http.Json.JsonOptions>(
                options =>
                    TasselliRuntime.ConfigureJson(
                        options.SerializerOptions,
                        new JsonTimeOptions
                        {
                            ConfigureNumbers = configureNumbers,
                            NumberHandling = numberHandling,
                            OutputZone = () =>
                            {
                                HttpContext? http = provider
                                    .GetRequiredService<IHttpContextAccessor>()
                                    .HttpContext;
                                RequestPresentation? presentation =
                                    http?.Features.Get<RequestPresentation>();
                                return presentation
                                    ?.RequireHttpRequest()
                                    .TimeZone
                                    ?? throw new InvalidOperationException(
                                        "Presentation.NoHttpRequest: request-zone JSON requires UseTasselliPresentation."
                                    );
                            },
                        }
                    )
            )
        );
        return services;
    }
}
