// Minimal Tasselli host: password identity and sessions, nothing else.
using Tasselli.Benchmarks;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
BenchHost.Configure(builder);
IdentityBench.AddServices(builder);
WebApplication app = builder.Build();
app.UseForwardedHeaders();
app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
IdentityBench.MapRoutes(app);
return await IdentityBench.RunAsync(app, args);
