using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Tasselli.Observability;

namespace Tasselli.Integrations.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class TelemetryRegistrationCollection
{
    public const string Name = "Telemetry registration";
}

// Every meter and activity source a Tasselli assembly declares reaches the
// providers AddTasselliObservability builds. A new name fails here until it
// is subscribed. The probes listen process-wide, so these tests run alone.
[Collection(TelemetryRegistrationCollection.Name)]
public sealed partial class TelemetryRegistrationTests
{
    [Fact]
    public void EveryDeclaredMeterAndSourceIsSubscribed()
    {
        (HashSet<string> meters, HashSet<string> sources) = Declared();
        Assert.Contains("Tasselli.Auditing", meters);
        Assert.Contains("Tasselli.Notifications", meters);
        Assert.Contains("Tasselli.Mcp", sources);
        using IHost host = BuildHost();
        _ = host.Services.GetRequiredService<MeterProvider>();
        _ = host.Services.GetRequiredService<TracerProvider>();
        foreach (string name in meters)
        {
            using var meter = new Meter(name);
            Assert.True(
                meter.CreateCounter<long>("tasselli.test.probe").Enabled,
                $"Meter {name} is not subscribed."
            );
        }
        foreach (
            string name in sources.Where(x =>
                x != ObservabilityRegistration.DatabaseSourceName
            )
        )
        {
            using var source = new ActivitySource(name);
            Assert.True(
                source.HasListeners(),
                $"Activity source {name} is not subscribed."
            );
        }
    }

    [Fact]
    public void EveryProjectDeclaringTelemetryIsChecked()
    {
        string root = FindRoot();
        var missing = new List<string>();
        foreach (
            string project in Directory.GetDirectories(
                Path.Combine(root, "src")
            )
        )
        {
            bool declares = Directory
                .EnumerateFiles(project, "*.cs", SearchOption.AllDirectories)
                .Where(x =>
                    !x.Contains(
                        Path.DirectorySeparatorChar
                            + "obj"
                            + Path.DirectorySeparatorChar,
                        StringComparison.Ordinal
                    )
                )
                .Any(x => Declaration().IsMatch(File.ReadAllText(x)));
            string name = Path.GetFileName(project);
            if (declares && !TryLoad(name))
            {
                missing.Add(name);
            }
        }
        Assert.True(
            missing.Count == 0,
            "Reference these projects from this test project: "
                + string.Join(", ", missing)
        );
    }

    private static IHost BuildHost()
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.AddTasselliObservability(options =>
        {
            options.ServiceName = "registration-fixture";
            options.EnableConsoleSink = false;
        });
        // Without a reader the meter provider subscribes to nothing.
        builder.Services.ConfigureOpenTelemetryMeterProvider(metrics =>
            metrics.AddReader(
                new BaseExportingMetricReader(new DiscardingExporter())
            )
        );
        return builder.Build();
    }

    private static (HashSet<string> Meters, HashSet<string> Sources) Declared()
    {
        var meters = new HashSet<string>(StringComparer.Ordinal);
        var sources = new HashSet<string>(StringComparer.Ordinal);
        foreach (Assembly assembly in TasselliAssemblies())
        {
            foreach (Type type in Types(assembly))
            {
                if (type.ContainsGenericParameters)
                {
                    continue;
                }
                const BindingFlags flags =
                    BindingFlags.Static
                    | BindingFlags.Public
                    | BindingFlags.NonPublic
                    | BindingFlags.DeclaredOnly;
                IEnumerable<object?> values = type.GetFields(flags)
                    .Where(x =>
                        x.FieldType == typeof(Meter)
                        || x.FieldType == typeof(ActivitySource)
                    )
                    .Select(x => x.GetValue(null))
                    .Concat(
                        type.GetProperties(flags)
                            .Where(x =>
                                x.GetIndexParameters().Length == 0
                                && (
                                    x.PropertyType == typeof(Meter)
                                    || x.PropertyType == typeof(ActivitySource)
                                )
                            )
                            .Select(x => x.GetValue(null))
                    );
                foreach (object? value in values)
                {
                    if (value is Meter meter)
                    {
                        meters.Add(meter.Name);
                    }
                    else if (value is ActivitySource source)
                    {
                        sources.Add(source.Name);
                    }
                }
            }
        }
        return (meters, sources);
    }

    private static IEnumerable<Assembly> TasselliAssemblies()
    {
        string root = FindRoot();
        foreach (
            string project in Directory.GetDirectories(
                Path.Combine(root, "src")
            )
        )
        {
            string name = Path.GetFileName(project);
            if (TryLoad(name))
            {
                yield return Assembly.Load(name);
            }
        }
    }

    private static IEnumerable<Type> Types(Assembly assembly)
    {
        try
        {
            return assembly.GetTypes();
        }
        catch (ReflectionTypeLoadException ex)
        {
            return ex.Types.OfType<Type>();
        }
    }

    private static bool TryLoad(string name)
    {
        if (!File.Exists(Path.Combine(AppContext.BaseDirectory, name + ".dll")))
        {
            return false;
        }
        _ = Assembly.Load(name);
        return true;
    }

    private static string FindRoot()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx")))
            {
                return directory.FullName;
            }
        }
        throw new InvalidOperationException("Tasselli.slnx was not found.");
    }

    [GeneratedRegex(
        @"\b(Meter|ActivitySource)\s+\w+\s*(\{\s*get;\s*\})?\s*=\s*new\s*\("
            + @"|new\s+(Meter|ActivitySource)\s*\("
    )]
    private static partial Regex Declaration();

    private sealed class DiscardingExporter : BaseExporter<Metric>
    {
        public override ExportResult Export(in Batch<Metric> batch) =>
            ExportResult.Success;
    }
}
