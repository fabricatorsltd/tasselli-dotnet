using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Integrations.Tests;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Net;
using Xunit;

namespace Tasselli.Tests;

/// <summary>Options copied by hand: each copy has every option.</summary>
public sealed class OptionCopyTests
{
    private const string Resolver = "PresentationResolver";

    [Fact]
    public void The_guarded_client_keeps_every_option()
    {
        using var root = new TestAuthority();
        var options = new GuardedHttpOptions
        {
            Destinations = GuardedDestinations.AllowList,
            AllowAsync = (_, _) => ValueTask.FromResult(true),
            RequireHttps = false,
            AllowedPorts = [8443],
            AddressFamilies = GuardedAddressFamilies.IPv4Only,
            PrivateNetwork = GuardedPrivateNetwork.AllowPrivate,
            AllowSingleLabelNames = true,
            DeniedNetworks = [IPNetwork.Parse("10.1.0.0/16")],
            DenyAddress = _ => false,
            ExclusiveTrustedRoots = [root.Public],
            MaximumCandidates = 3,
            ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(1.5),
            Timeout = TimeSpan.FromSeconds(11.5),
            MaximumResponseBytes = 1234,
            MaximumResponseHeadersKilobytes = 17,
            PooledConnectionLifetime = TimeSpan.FromMinutes(3.5),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2.5),
            MaxConnectionsPerServer = 7,
            SuppressActivityHeaders = true,
        };
        options.ResponseOverflow = Enum.GetValues<GuardedOverflow>()
            .First(value => value != options.ResponseOverflow);

        object snapshot = typeof(GuardedHttpClientFactory)
            .GetNestedType("Snapshot", BindingFlags.NonPublic)!
            .GetMethod("From")!
            .Invoke(null, [options])!;

        // Destinations is checked against AllowAsync, which decides.
        OptionCopies.AssertComplete(
            options,
            snapshot,
            nameof(GuardedHttpOptions.Destinations)
        );
    }

    [Fact]
    public void The_presentation_resolver_keeps_every_option()
    {
        PresentationOptions options = null!;
        object resolver = new ServiceCollection()
            .AddTasselliPresentation(target =>
            {
                options = target;
                target.LocaleHeader = "x-l";
                target.TimeZoneHeader = "x-z";
                target.DefaultLocale = "it-IT";
                target.DefaultTimeZone = "Europe/Rome";
                target.SupportedLocales = ["it-IT", "fr-FR"];
                target.SupportedTimeZones = ["Europe/Rome", "UTC"];
                target.RejectUnsupportedOverrides = false;
                target.EmitContentLanguageHeader = false;
                target.EmitResolvedLocaleHeader = false;
                target.EmitResolvedTimeZoneHeader = false;
                target.AddVaryHeader = false;
                target.RequireHttpContext = true;
                target.RequireAuthenticationMiddleware = true;
                target.OnInvalidPreferences = (_, _) => Task.CompletedTask;
            })
            .Select(service => service.ImplementationInstance)
            .Single(instance => instance?.GetType().Name == Resolver)!;

        OptionCopies.AssertComplete(
            options,
            Copy(),
            nameof(PresentationOptions.SupportedLocales),
            nameof(PresentationOptions.SupportedTimeZones),
            nameof(PresentationOptions.AcceptAnyResolvableTimeZone)
        );
        Assert.Equal(
            options.SupportedLocales,
            Kept<Dictionary<string, CultureInfo>>("_cultures").Keys
        );
        Assert.Equal(
            options.SupportedTimeZones,
            Kept<Dictionary<string, TimeZoneInfo>>("_zones").Keys
        );
        Assert.False(Kept<bool>("_acceptAnyZone"));

        // A value that is not copied is false: the options that are true by
        // default show it only here. With any zone, the list is the system's.
        resolver = new ServiceCollection()
            .AddTasselliPresentation(target =>
            {
                options = target;
                target.AcceptAnyResolvableTimeZone = true;
            })
            .Select(service => service.ImplementationInstance)
            .Single(instance => instance?.GetType().Name == Resolver)!;
        Assert.All(
            typeof(PresentationOptions)
                .GetProperties()
                .Where(option => !option.PropertyType.IsArray),
            option =>
                Assert.Equal(option.GetValue(options), option.GetValue(Copy()))
        );

        // The resolver has other names for some of them.
        PresentationOptions Copy() =>
            new()
            {
                LocaleHeader = Kept<string>("LocaleHeader"),
                TimeZoneHeader = Kept<string>("TimeZoneHeader"),
                DefaultLocale = Kept<string>("_defaultLocale"),
                DefaultTimeZone = Kept<string>("_defaultZone"),
                AcceptAnyResolvableTimeZone = Kept<bool>("_acceptAnyZone"),
                RejectUnsupportedOverrides = Kept<bool>("_rejectUnsupported"),
                EmitContentLanguageHeader = Kept<bool>(
                    "EmitContentLanguageHeader"
                ),
                EmitResolvedLocaleHeader = Kept<bool>(
                    "EmitResolvedLocaleHeader"
                ),
                EmitResolvedTimeZoneHeader = Kept<bool>(
                    "EmitResolvedTimeZoneHeader"
                ),
                AddVaryHeader = Kept<bool>("AddVaryHeader"),
                RequireHttpContext = Kept<bool>("_requireHttpContext"),
                RequireAuthenticationMiddleware = Kept<bool>(
                    "RequireAuthenticationMiddleware"
                ),
                OnInvalidPreferences = Kept<
                    Func<HttpContext, PresentationPreferenceError, Task>
                >("OnInvalidPreferences"),
            };

        T Kept<T>(string name)
        {
            const BindingFlags all =
                BindingFlags.Instance
                | BindingFlags.Public
                | BindingFlags.NonPublic;
            Type type = resolver.GetType();
            return type.GetProperty(name, all) is { } property
                ? (T)property.GetValue(resolver)!
                : (T)type.GetField(name, all)!.GetValue(resolver)!;
        }
    }

    [Fact]
    public void The_runtime_defaults_keep_every_json_option()
    {
        var options = new JsonTimeOptions
        {
            ConfigureTimestamps = false,
            ConfigureNumbers = false,
            NumberHandling = JsonNumberHandling.AllowReadingFromString,
            OutputZone = () => TimeZoneInfo.Utc,
            NormalizeOutputToUtc = true,
        };
        var services = new ServiceCollection();
        services.AddTasselliRuntimeDefaults(target =>
        {
            target.ConfigureTimestamps = options.ConfigureTimestamps;
            target.ConfigureNumbers = options.ConfigureNumbers;
            target.NumberHandling = options.NumberHandling;
            target.OutputZone = options.OutputZone;
            target.NormalizeOutputToUtc = options.NormalizeOutputToUtc;
        });

        // The copy lives only in the delegate that configures the options.
        object target = services
            .Select(service => service.ImplementationInstance)
            .OfType<ConfigureNamedOptions<JsonOptions>>()
            .Single()
            .Action!.Target!;
        object copy = target
            .GetType()
            .GetFields()
            .Single(field => field.FieldType == typeof(JsonTimeOptions))
            .GetValue(target)!;

        OptionCopies.AssertComplete(options, copy);
    }
}
