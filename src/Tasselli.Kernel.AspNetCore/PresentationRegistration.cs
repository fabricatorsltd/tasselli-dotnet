using System.Globalization;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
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
    public bool RejectUnsupportedOverrides { get; set; } = true;
    public bool AcceptAnyResolvableTimeZone { get; set; }
    public bool EmitContentLanguageHeader { get; set; } = true;
    public bool EmitResolvedLocaleHeader { get; set; } = true;
    public bool EmitResolvedTimeZoneHeader { get; set; } = true;
    public bool AddVaryHeader { get; set; } = true;
    public bool RequireHttpContext { get; set; }
    public bool RequireAuthenticationMiddleware { get; set; }

    /// <summary>Trusted response formatter, called after setting HTTP 400 and no-store.</summary>
    public Func<
        HttpContext,
        PresentationPreferenceError,
        Task
    >? OnInvalidPreferences { get; set; }
}

public static class PresentationRegistration
{
    public static IServiceCollection AddFoundationRuntimeDefaults(
        this IServiceCollection services
    ) => services.AddFoundationRuntimeDefaults(_ => { });

    public static IServiceCollection AddFoundationRuntimeDefaults(
        this IServiceCollection services,
        Action<JsonTimeOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        var timeOptions = new JsonTimeOptions();
        configure(timeOptions);
        var snapshot = new JsonTimeOptions
        {
            NormalizeOutputToUtc = timeOptions.NormalizeOutputToUtc,
            ConfigureTimestamps = timeOptions.ConfigureTimestamps,
            ConfigureNumbers = timeOptions.ConfigureNumbers,
            NumberHandling = timeOptions.NumberHandling,
            OutputZone = timeOptions.OutputZone,
        };
        return services.ConfigureHttpJsonOptions(options =>
            FoundationRuntime.ConfigureJson(options.SerializerOptions, snapshot)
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
                PresentationResolver resolver =
                    http.RequestServices.GetRequiredService<PresentationResolver>();
                if (
                    resolver.RequireAuthenticationMiddleware
                    && http.Features.Get<IAuthenticationFeature>() is null
                )
                {
                    throw new InvalidOperationException(
                        "UseFoundationPresentation must follow UseAuthentication."
                    );
                }
                RequestPresentation presentation;
                try
                {
                    presentation =
                        http.RequestServices.GetRequiredService<RequestPresentation>();
                }
                catch (InvalidPresentationPreferenceException error)
                {
                    http.Response.StatusCode = StatusCodes.Status400BadRequest;
                    http.Response.Headers.CacheControl = "no-store";
                    if (resolver.OnInvalidPreferences is { } formatError)
                    {
                        await formatError(http, error.Error);
                    }
                    else
                    {
                        await http.Response.WriteAsJsonAsync(
                            new
                            {
                                code = "Presentation.InvalidPreferences",
                                traceId = FoundationTraceId.Get(http),
                            },
                            http.RequestAborted
                        );
                    }
                    return;
                }
                http.Features.Set(presentation);
                http.Response.OnStarting(() =>
                {
                    if (resolver.EmitContentLanguageHeader)
                    {
                        http.Response.Headers.ContentLanguage = presentation
                            .Culture
                            .Name;
                    }
                    if (resolver.EmitResolvedLocaleHeader)
                    {
                        http.Response.Headers["x-resolved-locale"] =
                            presentation.Culture.Name;
                    }
                    if (resolver.EmitResolvedTimeZoneHeader)
                    {
                        http.Response.Headers["x-resolved-timezone"] =
                            presentation.TimeZone.Id;
                    }
                    if (!resolver.AddVaryHeader)
                    {
                        return Task.CompletedTask;
                    }
                    var vary = new HashSet<string>(
                        http.Response.Headers.Vary.ToString()
                            .Split(
                                ',',
                                StringSplitOptions.TrimEntries
                                    | StringSplitOptions.RemoveEmptyEntries
                            ),
                        StringComparer.OrdinalIgnoreCase
                    );
                    if (vary.Contains("*"))
                    {
                        return Task.CompletedTask;
                    }
                    vary.Add(resolver.LocaleHeader);
                    vary.Add(resolver.TimeZoneHeader);
                    vary.Add("Accept-Language");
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
        private readonly bool _rejectUnsupported;
        private readonly bool _acceptAnyZone;
        private readonly bool _requireHttpContext;
        public string LocaleHeader { get; }
        public string TimeZoneHeader { get; }
        public bool EmitContentLanguageHeader { get; }
        public bool EmitResolvedLocaleHeader { get; }
        public bool EmitResolvedTimeZoneHeader { get; }
        public bool AddVaryHeader { get; }
        public bool RequireAuthenticationMiddleware { get; }
        public Func<
            HttpContext,
            PresentationPreferenceError,
            Task
        >? OnInvalidPreferences { get; }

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
                || options.SupportedTimeZones is not { Length: <= 500 }
                || !options.AcceptAnyResolvableTimeZone
                    && options.SupportedTimeZones.Length == 0
            )
            {
                throw new ArgumentException(
                    "Invalid presentation configuration."
                );
            }
            LocaleHeader = options.LocaleHeader;
            TimeZoneHeader = options.TimeZoneHeader;
            EmitContentLanguageHeader = options.EmitContentLanguageHeader;
            EmitResolvedLocaleHeader = options.EmitResolvedLocaleHeader;
            EmitResolvedTimeZoneHeader = options.EmitResolvedTimeZoneHeader;
            AddVaryHeader = options.AddVaryHeader;
            _requireHttpContext = options.RequireHttpContext;
            RequireAuthenticationMiddleware =
                options.RequireAuthenticationMiddleware;
            OnInvalidPreferences = options.OnInvalidPreferences;
            _rejectUnsupported = options.RejectUnsupportedOverrides;
            _acceptAnyZone = options.AcceptAnyResolvableTimeZone;
            _cultures = options
                .SupportedLocales.Select(CultureInfo.GetCultureInfo)
                .ToDictionary(
                    culture => culture.Name,
                    StringComparer.OrdinalIgnoreCase
                );
            _zones = (
                _acceptAnyZone
                    ? TimeZoneInfo.GetSystemTimeZones()
                    : options.SupportedTimeZones.Select(
                        TimeZoneInfo.FindSystemTimeZoneById
                    )
            ).ToDictionary(zone => zone.Id, StringComparer.OrdinalIgnoreCase);
            _defaultLocale = options.DefaultLocale;
            _defaultZone = options.DefaultTimeZone;
            if (
                !_cultures.ContainsKey(_defaultLocale)
                || ResolveZone(_defaultZone) is null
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
            if (request is null && _requireHttpContext)
            {
                throw new InvalidOperationException(
                    "Presentation.NoHttpRequest: provide explicit job preferences."
                );
            }
            (string? locale, bool invalidLocale) = ReadOverride(
                request,
                LocaleHeader
            );
            (string? zone, bool invalidZone) = ReadOverride(
                request,
                TimeZoneHeader
            );
            string? matchedLocale = locale is null ? null : MatchLocale(locale);
            TimeZoneInfo? matchedZone = zone is null ? null : ResolveZone(zone);
            bool localeFallback =
                invalidLocale || locale is not null && matchedLocale is null;
            bool zoneFallback =
                invalidZone || zone is not null && matchedZone is null;
            if (_rejectUnsupported && (localeFallback || zoneFallback))
            {
                throw new InvalidPresentationPreferenceException(
                    new(
                        PresentationPreferenceErrorKind.Unsupported,
                        localeFallback ? LocaleHeader : TimeZoneHeader
                    )
                );
            }
            return new(
                _cultures[
                    matchedLocale
                        ?? (
                            locale is null && !invalidLocale
                                ? Negotiate(request)
                                : null
                        )
                        ?? _defaultLocale
                ],
                matchedZone ?? ResolveZone(_defaultZone)!
            )
            {
                LocaleOverrideFallback = localeFallback,
                TimeZoneOverrideFallback = zoneFallback,
                HasHttpRequest = request is not null,
            };
        }

        private (string? Value, bool Invalid) ReadOverride(
            HttpRequest? request,
            string name
        )
        {
            try
            {
                return (Read(request, name), false);
            }
            catch (InvalidPresentationPreferenceException)
                when (!_rejectUnsupported)
            {
                ILogger<PresentationOptions>? logger =
                    request?.HttpContext.RequestServices.GetService<
                        ILogger<PresentationOptions>
                    >();
                if (logger?.IsEnabled(LogLevel.Debug) == true)
                {
                    logger.LogDebug(
                        "Malformed presentation override {HeaderName} fell back to its default.",
                        name
                    );
                }
                return (null, true);
            }
        }

        private TimeZoneInfo? ResolveZone(string id) =>
            _zones.TryGetValue(id, out TimeZoneInfo? zone) ? zone
            : _acceptAnyZone
            && TimeZoneInfo.TryFindSystemTimeZoneById(id, out zone)
                ? zone
            : null;

        private string? MatchLocale(string tag) =>
            _cultures.ContainsKey(tag)
                ? tag
                : _cultures.Keys.FirstOrDefault(value =>
                    value
                        .Split('-')[0]
                        .Equals(
                            tag.Split('-')[0],
                            StringComparison.OrdinalIgnoreCase
                        )
                );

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
                throw InvalidHeader("Accept-Language");
            }
            try
            {
                IList<StringWithQualityHeaderValue> candidates = request
                    .GetTypedHeaders()
                    .AcceptLanguage;
                if (candidates.Count > 16)
                {
                    throw InvalidHeader("Accept-Language");
                }
                foreach (
                    StringWithQualityHeaderValue? candidate in candidates
                        .Where(value => (value.Quality ?? 1) > 0)
                        .OrderByDescending(value => value.Quality ?? 1)
                )
                {
                    string tag = candidate.Value.ToString();
                    string? fallback = MatchLocale(tag);
                    if (fallback is not null)
                    {
                        return fallback;
                    }
                }
            }
            catch (FormatException)
            {
                throw InvalidHeader("Accept-Language");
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
                || value.Contains(',', StringComparison.Ordinal)
                || string.IsNullOrWhiteSpace(value)
            )
            {
                throw InvalidHeader(name);
            }
            return value.Trim();
        }

        private static bool Header(string value) =>
            value is { Length: > 0 and <= 64 }
            && value.All(character =>
                char.IsAsciiLetterOrDigit(character) || character == '-'
            );

        private static InvalidPresentationPreferenceException InvalidHeader(
            string name
        ) => new(new(PresentationPreferenceErrorKind.Malformed, name));
    }
}
