using System.Net;
using System.Reflection;
using System.Text.Json.Serialization;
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
