using System.Globalization;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace Fabricators.Kernel.AspNetCore;

public sealed class PresentationOptions
{
    public string LocaleHeader { get; set; } = "x-locale";
    public string TimeZoneHeader { get; set; } = "x-timezone";
    public string DefaultLocale { get; set; } = "en-US";
    public string DefaultTimeZone { get; set; } = "UTC";
    public string[] SupportedLocales { get; set; } = ["en-US"];
    public string[] SupportedTimeZones { get; set; } = ["UTC"];
}

public static class PresentationRegistration
{
    public static IServiceCollection AddFoundationRuntimeDefaults(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        return services.ConfigureHttpJsonOptions(options =>
            FoundationRuntime.ConfigureJson(options.SerializerOptions)
        );
    }

    public static IServiceCollection AddFoundationPresentation(
        this IServiceCollection services,
        Action<PresentationOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        var options = new PresentationOptions();
        configure(options);
        var resolver = new PresentationResolver(options);
        services.AddSingleton(resolver);
        services.AddHttpContextAccessor();
        services.AddScoped(provider =>
            resolver.Resolve(
                provider
                    .GetRequiredService<IHttpContextAccessor>()
                    .HttpContext?.Request
            )
        );
        return services;
    }

    public static IApplicationBuilder UseFoundationPresentation(
        this IApplicationBuilder app
    ) =>
        app.Use(
            async (http, next) =>
            {
                RequestPresentation presentation;
                try
                {
                    presentation =
                        http.RequestServices.GetRequiredService<RequestPresentation>();
                }
                catch (ArgumentException)
                {
                    http.Response.StatusCode = StatusCodes.Status400BadRequest;
                    http.Response.Headers.CacheControl = "no-store";
                    await http.Response.WriteAsJsonAsync(
                        new { code = "Presentation.InvalidPreferences" },
                        http.RequestAborted
                    );
                    return;
                }
                PresentationResolver resolver =
                    http.RequestServices.GetRequiredService<PresentationResolver>();
                http.Response.OnStarting(() =>
                {
                    http.Response.Headers.ContentLanguage = presentation
                        .Culture
                        .Name;
                    http.Response.Headers["x-resolved-locale"] = presentation
                        .Culture
                        .Name;
                    http.Response.Headers["x-resolved-timezone"] = presentation
                        .TimeZone
                        .Id;
                    var vary = new HashSet<string>(
                        http.Response.Headers.Vary.ToString()
                            .Split(
                                ',',
                                StringSplitOptions.TrimEntries
                                    | StringSplitOptions.RemoveEmptyEntries
                            ),
                        StringComparer.OrdinalIgnoreCase
                    )
                    {
                        resolver.LocaleHeader,
                        resolver.TimeZoneHeader,
                        "Accept-Language",
                    };
                    http.Response.Headers.Vary = string.Join(
                        ", ",
                        vary.Order(StringComparer.OrdinalIgnoreCase)
                    );
                    return Task.CompletedTask;
                });
                await next(http);
            }
        );

    private sealed class PresentationResolver
    {
        private readonly Dictionary<string, CultureInfo> _cultures;
        private readonly Dictionary<string, TimeZoneInfo> _zones;
        private readonly string _defaultLocale;
        private readonly string _defaultZone;
        public string LocaleHeader { get; }
        public string TimeZoneHeader { get; }

        public PresentationResolver(PresentationOptions options)
        {
            if (
                !Header(options.LocaleHeader)
                || !Header(options.TimeZoneHeader)
                || options.LocaleHeader.Equals(
                    options.TimeZoneHeader,
                    StringComparison.OrdinalIgnoreCase
                )
                || options.LocaleHeader.Equals(
                    "Accept-Language",
                    StringComparison.OrdinalIgnoreCase
                )
                || options.TimeZoneHeader.Equals(
                    "Accept-Language",
                    StringComparison.OrdinalIgnoreCase
                )
                || options.SupportedLocales is not { Length: > 0 and <= 100 }
                || options.SupportedTimeZones is not { Length: > 0 and <= 500 }
            )
            {
                throw new ArgumentException(
                    "Invalid presentation configuration."
                );
            }
            LocaleHeader = options.LocaleHeader;
            TimeZoneHeader = options.TimeZoneHeader;
            _cultures = options
                .SupportedLocales.Select(CultureInfo.GetCultureInfo)
                .ToDictionary(
                    culture => culture.Name,
                    StringComparer.OrdinalIgnoreCase
                );
            _zones = options
                .SupportedTimeZones.Select(TimeZoneInfo.FindSystemTimeZoneById)
                .ToDictionary(zone => zone.Id, StringComparer.Ordinal);
            _defaultLocale = options.DefaultLocale;
            _defaultZone = options.DefaultTimeZone;
            if (
                !_cultures.ContainsKey(_defaultLocale)
                || !_zones.ContainsKey(_defaultZone)
                || _cultures.ContainsKey(string.Empty)
            )
            {
                throw new ArgumentException(
                    "Explicit supported presentation defaults are required."
                );
            }
        }

        public RequestPresentation Resolve(HttpRequest? request)
        {
            string? locale = Read(request, LocaleHeader);
            string? zone = Read(request, TimeZoneHeader);
            if (
                locale is not null && !_cultures.ContainsKey(locale)
                || zone is not null && !_zones.ContainsKey(zone)
            )
            {
                throw new ArgumentException(
                    "Unsupported presentation preferences."
                );
            }
            return new(
                _cultures[locale ?? Negotiate(request) ?? _defaultLocale],
                _zones[zone ?? _defaultZone]
            );
        }

        private string? Negotiate(HttpRequest? request)
        {
            if (
                request is null
                || !request.Headers.ContainsKey("Accept-Language")
            )
            {
                return null;
            }
            if (request.Headers.AcceptLanguage.ToString().Length > 2048)
            {
                throw new ArgumentException(
                    "Presentation header exceeds bounds."
                );
            }
            try
            {
                IList<StringWithQualityHeaderValue> candidates = request
                    .GetTypedHeaders()
                    .AcceptLanguage;
                if (candidates.Count > 16)
                {
                    throw new ArgumentException(
                        "Too many presentation preferences."
                    );
                }
                foreach (
                    StringWithQualityHeaderValue? candidate in candidates
                        .Where(value => (value.Quality ?? 1) > 0)
                        .OrderByDescending(value => value.Quality ?? 1)
                )
                {
                    string tag = candidate.Value.ToString();
                    if (_cultures.ContainsKey(tag))
                    {
                        return tag;
                    }
                    string language = tag.Split('-')[0];
                    string? fallback = _cultures.Keys.FirstOrDefault(value =>
                        value
                            .Split('-')[0]
                            .Equals(
                                language,
                                StringComparison.OrdinalIgnoreCase
                            )
                    );
                    if (fallback is not null)
                    {
                        return fallback;
                    }
                }
            }
            catch (FormatException)
            {
                throw new ArgumentException(
                    "Malformed presentation preferences."
                );
            }
            return null;
        }

        private static string? Read(HttpRequest? request, string name)
        {
            if (
                request is null
                || !request.Headers.TryGetValue(name, out StringValues values)
            )
            {
                return null;
            }
            if (
                values.Count != 1
                || values[0] is not { Length: > 0 and <= 128 } value
                || value.Any(char.IsControl)
            )
            {
                throw new ArgumentException("Invalid presentation header.");
            }
            return value;
        }

        private static bool Header(string value) =>
            value is { Length: > 0 and <= 64 }
            && value.All(character =>
                char.IsAsciiLetterOrDigit(character) || character == '-'
            );
    }
}
