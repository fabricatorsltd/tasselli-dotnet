using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Integrations.Tests;

// A host with the access gate and a probe route that reads the gate the way an
// evaluation point does. The socket peer of a request comes from the
// X-Test-Peer header, set by a startup filter registered before access, as a
// real connection's address would be set before any middleware.
internal sealed class AccessGateHost : IAsyncDisposable
{
    public const string Secret = "0123456789abcdef0123456789abcdef-test-secret";

    public const string Probe = "/probe";

    private IHost? _host;

    public ConcurrentQueue<SecuritySignal> Signals { get; } = new();

    public ConcurrentQueue<string> Errors { get; } = new();

    public CountingResolver Resolver { get; } = new();

    public TestClock Clock { get; } =
        new(new DateTimeOffset(2026, 12, 12, 10, 0, 0, TimeSpan.Zero));

    public HttpClient Client { get; private set; } = null!;

    // The runtime blocks the store of the host lists.
    public ImmutableArray<SourceBlock> StoredBlocks { get; set; } = [];

    public IServiceProvider Services => _host!.Services;

    public static Action<TasselliAccessOptions> Socket(
        Action<TasselliAccessOptions>? more = null
    ) =>
        options =>
        {
            options.AddressSource = ClientAddressSource.SocketPeer;
            more?.Invoke(options);
        };

    public static Action<TasselliAccessOptions> Bff(
        Action<TasselliAccessOptions>? more = null
    ) =>
        options =>
        {
            options.AddressSource = ClientAddressSource.BffAuthenticated;
            options.BffPeers = ["10.1.0.0/16"];
            options.BffClientIp = new BffClientIpOptions
            {
                TrustBffClientIpHeader = true,
                BffClientIpSecret = Secret,
            };
            more?.Invoke(options);
        };

    public async Task StartAsync(
        Action<TasselliAccessOptions>? configure,
        Action<IServiceCollection>? services = null,
        Action<IApplicationBuilder>? pipeline = null,
        string environment = "Production",
        Dictionary<string, string?>? configuration = null,
        bool store = true,
        bool validateScopes = false,
        bool routing = true,
        bool webDefaults = false,
        bool preserveContext = false
    )
    {
        HostBuilder builder = new();
        if (configuration is not null)
        {
            builder.ConfigureAppConfiguration(config =>
                config.AddInMemoryCollection(configuration)
            );
        }
        builder
            .UseEnvironment(environment)
            .UseDefaultServiceProvider(options =>
                options.ValidateScopes = options.ValidateOnBuild =
                    validateScopes
            );
        void ConfigureWeb(IWebHostBuilder web)
        {
            // PreserveExecutionContext lets an AsyncLocal of the test, such
            // as the AccessMetrics filter, reach the request pipeline.
            web.UseTestServer(server =>
                server.PreserveExecutionContext = preserveContext
            );
            web.ConfigureLogging(logging =>
                logging.AddProvider(new ErrorSink(Errors))
            );
            web.ConfigureServices(collection =>
            {
                collection.AddRouting();
                collection.AddSingleton<TimeProvider>(Clock);
                collection.AddSingleton<ISecuritySignalWriter>(
                    new SignalSink(Signals)
                );
                collection.AddSingleton<ICountryResolver>(Resolver);
                if (store)
                {
                    // Read by the runtime block refresh of AddTasselliAccess.
                    collection.AddScoped<IAccessPolicyStore>(_ => new BlockList(
                        this
                    ));
                }
                collection.AddSingleton<IStartupFilter, PeerFilter>();
                if (configure is not null)
                {
                    collection.AddTasselliAccess(configure);
                }
                services?.Invoke(collection);
            });
            web.Configure(app =>
            {
                pipeline?.Invoke(app);
                if (routing)
                {
                    app.UseRouting();
                }
                app.UseEndpoints(endpoints =>
                {
                    endpoints.Map(Probe, ProbeAsync);
                    // A route that never asks the gate for anything.
                    endpoints.Map("/nothing", http =>
                        http.Response.WriteAsync("ok")
                    );
                    // A route that is the Login point.
                    endpoints.Map("/login-point", async http =>
                    {
                        AccessRequestContext context =
                            http.RequestServices.GetRequiredService<AccessRequestContext>();
                        context.UsePoint(AccessPoint.Login);
                        PreSessionResult result = await context.PreSessionAsync(
                            http.RequestAborted
                        );
                        await http.Response.WriteAsync(
                            result.Status.ToString()
                        );
                    });
                });
            });
        }
        // The web host defaults read FORWARDEDHEADERS_ENABLED, as
        // WebApplication.CreateBuilder does.
        if (webDefaults)
        {
            builder.ConfigureWebHostDefaults(ConfigureWeb);
        }
        else
        {
            builder.ConfigureWebHost(ConfigureWeb);
        }
        _host = builder.Build();
        await _host.StartAsync();
        Client = _host.GetTestClient();
    }

    public Task<HttpResponseMessage> SendAsync(
        string? peer,
        params (string Name, string Value)[] headers
    ) => SendToAsync(Probe, peer, headers);

    public async Task<HttpResponseMessage> SendToAsync(
        string path,
        string? peer,
        params (string Name, string Value)[] headers
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (peer is not null)
        {
            request.Headers.Add("X-Test-Peer", peer);
        }
        foreach ((string name, string value) in headers)
        {
            request.Headers.TryAddWithoutValidation(name, value);
        }
        return await Client.SendAsync(request);
    }

    public async Task<ProbeResult> ProbeAsync(
        string? peer,
        params (string Name, string Value)[] headers
    )
    {
        using HttpResponseMessage response = await SendAsync(peer, headers);
        return new ProbeResult(
            (int)response.StatusCode,
            JsonDocument
                .Parse(await response.Content.ReadAsStringAsync())
                .RootElement.Clone()
        );
    }

    public IReadOnlyList<string> SignalRules() =>
        [.. Signals.Select(signal => signal.Rule)];

    public async ValueTask DisposeAsync()
    {
        Client?.Dispose();
        if (_host is not null)
        {
            await _host.StopAsync();
            _host.Dispose();
        }
    }

    private static async Task ProbeAsync(HttpContext http)
    {
        var body = new Dictionary<string, object?>();
        AccessGateLookup lookup = http.LookupAccessGate();
        body["gate"] = lookup.Status.ToString();
        int status = 200;
        if (lookup.Gate is { } gate)
        {
            body["address"] = gate.Address?.ToString();
            body["blocks"] = gate.Blocks.Status.ToString();
            PreSessionResult anonymous = await gate.PreSessionAsync(
                AccessPoint.Anonymous,
                http.RequestAborted
            );
            body["anonymous"] = anonymous.Status.ToString();
            // The same point again is the memoized answer.
            await gate.PreSessionAsync(
                AccessPoint.Anonymous,
                http.RequestAborted
            );
            AccessRequestContext context =
                http.RequestServices.GetRequiredService<AccessRequestContext>();
            body["available"] = context.IsAvailable;
            body["point"] = context.Point.ToString();
        }
        try
        {
            http.RequireAccessGate();
        }
        catch (StrongAuthenticationException error)
        {
            body["required"] = error.Code;
            body["clientStatus"] = error.ClientError is { } client
                ? ErrorHttpStatus.Resolve(client)
                : null;
            status = StatusCodes.Status503ServiceUnavailable;
        }
        if (!http.Response.HasStarted)
        {
            http.Response.StatusCode = status;
        }
        if (http.Response.HasStarted)
        {
            await http.Response.WriteAsync(JsonSerializer.Serialize(body));
            return;
        }
        await http.Response.WriteAsJsonAsync(body);
    }

    internal sealed record ProbeResult(int Status, JsonElement Body)
    {
        public string? Text(string name) =>
            Body.TryGetProperty(name, out JsonElement value)
            && value.ValueKind != JsonValueKind.Null
                ? value.ToString()
                : null;
    }

    internal sealed class CountingResolver : ICountryResolver
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public string? Country { get; set; }

        public ValueTask<string?> ResolveAsync(
            IPAddress address,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(Country);
        }
    }

    private sealed class PeerFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                app.Use(
                    (http, call) =>
                    {
                        if (
                            http.Request.Headers.TryGetValue(
                                "X-Test-Peer",
                                out Microsoft.Extensions.Primitives.StringValues peer
                            )
                        )
                        {
                            http.Connection.RemoteIpAddress = IPAddress.Parse(
                                peer.ToString()
                            );
                        }
                        return call(http);
                    }
                );
                next(app);
            };
    }

    // A store that lists StoredBlocks; nothing else of it is used.
    private sealed class BlockList(AccessGateHost host) : IAccessPolicyStore
    {
        public Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
            CancellationToken cancellationToken
        ) => Task.FromResult(host.StoredBlocks);

        public Task<AccessTenantPolicy> GetTenantPolicyAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AccessTenantSettings> GetTenantSettingsAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutTenantSettingsAsync(
            string tenantId,
            AccessTenantSettings settings,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutZoneAsync(
            string tenantId,
            TenantNetworkZone zone,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteZoneAsync(
            string tenantId,
            string zoneId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutRuleAsync(
            string tenantId,
            AccessRule rule,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteRuleAsync(
            string tenantId,
            string ruleId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutCountriesAsync(
            string tenantId,
            CountryConditions countries,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutBlockAsync(
            SourceBlock block,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteBlockAsync(
            string blockId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class SignalSink(ConcurrentQueue<SecuritySignal> queue)
        : ISecuritySignalWriter
    {
        public bool TryWrite(SecuritySignal signal)
        {
            queue.Enqueue(signal);
            return true;
        }
    }

    private sealed class ErrorSink(ConcurrentQueue<string> queue)
        : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) =>
            new Sink(categoryName, queue);

        public void Dispose() { }

        private sealed class Sink(
            string category,
            ConcurrentQueue<string> queue
        ) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            )
            {
                if (
                    logLevel >= LogLevel.Error
                    && category == "Tasselli.Authentication.Access"
                )
                {
                    queue.Enqueue(formatter(state, exception));
                }
            }
        }
    }
}
