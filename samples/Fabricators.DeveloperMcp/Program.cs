using Fabricators.DeveloperMcp;
using Fabricators.Mcp;
using Fabricators.Mcp.Contracts;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole(options =>
    options.LogToStandardErrorThreshold = LogLevel.Trace
);
builder.Services.AddSingleton<IMcpCallerBinder, DeveloperAuthority>();
builder.Services.AddSingleton<IMcpToolAuthorization, DeveloperAuthority>();
builder
    .Services.AddFabricatorsMcp(
        DocumentationCatalog.Create(),
        readOnlyCatalog: true
    )
    .WithStdioServerTransport();
await builder.Build().RunAsync();
