using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.DeveloperMcp;
using Tasselli.Mcp;
using Tasselli.Mcp.Contracts;

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole(options =>
    options.LogToStandardErrorThreshold = LogLevel.Trace
);
builder.Services.AddSingleton<IMcpCallerBinder, DeveloperAuthority>();
builder.Services.AddSingleton<IMcpToolAuthorization, DeveloperAuthority>();
builder
    .Services.AddTasselliMcp(
        DocumentationCatalog.Create(),
        readOnlyCatalog: true
    )
    .WithStdioServerTransport();
await builder.Build().RunAsync();
