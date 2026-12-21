using System.Diagnostics;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Benchmarks;

// Shared by the benchmark apps: the listening ports, the trusted proxy and the
// metrics snapshot the run scripts read before and after each run.
public static class BenchHost
{
    public const int AppPort = 5080;
    public const int AdminPort = 5081;

    private static long _dbCommands;
    private static readonly DateTime StartedAt = Process.GetCurrentProcess().StartTime.ToUniversalTime();

    private static long _dbTransactionCommands;

    public static void CountDbCommand() => Interlocked.Increment(ref _dbCommands);

    public static void CountDbTransactionCommand() =>
        Interlocked.Increment(ref _dbTransactionCommands);

    // The app answers plain HTTP on AppPort and believes X-Forwarded-For and
    // X-Forwarded-Proto from the networks in BENCH_TRUSTED_PROXIES (the load
    // generator), as it would behind a TLS-terminating proxy. The admin port
    // listens on loopback only.
    public static void Configure(WebApplicationBuilder builder)
    {
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.ListenAnyIP(AppPort);
            kestrel.ListenLocalhost(AdminPort);
        });
        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders =
                ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.ForwardLimit = 1;
            options.KnownProxies.Clear();
            options.KnownIPNetworks.Clear();
            string trusted =
                Environment.GetEnvironmentVariable("BENCH_TRUSTED_PROXIES")
                ?? "127.0.0.1/32,::1/128";
            foreach (string cidr in trusted.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(cidr.Trim()));
            }
        });
    }

    public static void MapAdmin(IEndpointRouteBuilder app)
    {
        AdminOnly(app.MapGet("/bench/metrics", Snapshot));
    }

    // Admin routes answer only on the loopback admin listener; the Host
    // header is not enough, since any client can send one.
    public static RouteHandlerBuilder AdminOnly(RouteHandlerBuilder route) =>
        route.AddEndpointFilter(
            (context, next) =>
                context.HttpContext.Connection.LocalPort == AdminPort
                    ? next(context)
                    : ValueTask.FromResult<object?>(Results.NotFound())
        );

    public static object Snapshot()
    {
        using var process = Process.GetCurrentProcess();
        process.Refresh();
        return new
        {
            uptimeSeconds = (DateTime.UtcNow - StartedAt).TotalSeconds,
            cpuSeconds = process.TotalProcessorTime.TotalSeconds,
            userCpuSeconds = process.UserProcessorTime.TotalSeconds,
            workingSetBytes = process.WorkingSet64,
            privateBytes = process.PrivateMemorySize64,
            managedHeapBytes = GC.GetTotalMemory(false),
            allocatedBytes = GC.GetTotalAllocatedBytes(false),
            gen0 = GC.CollectionCount(0),
            gen1 = GC.CollectionCount(1),
            gen2 = GC.CollectionCount(2),
            gcPauseMs = GC.GetTotalPauseDuration().TotalMilliseconds,
            threads = process.Threads.Count,
            threadPoolThreads = ThreadPool.ThreadCount,
            dbCommands = Interlocked.Read(ref _dbCommands),
            dbTransactionCommands = Interlocked.Read(ref _dbTransactionCommands),
            gcHeapCountSetting = AppContext.GetData("GCHeapCount")?.ToString(),
            gcDynamicAdaptationSetting = AppContext.GetData("System.GC.DynamicAdaptationMode")?.ToString(),
            serverGc = System.Runtime.GCSettings.IsServerGC,
            processorCount = Environment.ProcessorCount,
        };
    }
}
