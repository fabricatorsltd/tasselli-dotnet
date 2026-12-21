// The empty endpoint without Tasselli: the network, Kestrel and generator
// floor that every Tasselli scenario is reported against.
using Tasselli.Benchmarks;

WebApplicationBuilder builder = WebApplication.CreateSlimBuilder(args);
builder.Logging.ClearProviders();
BenchHost.Configure(builder);
WebApplication app = builder.Build();
app.UseForwardedHeaders();
app.MapGet("/bench/empty", () => Results.Text("ok"));
BenchHost.MapAdmin(app);
app.Run();
