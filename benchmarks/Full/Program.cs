// Full Tasselli host: the minimal host plus the features that change the
// measured routes: password reset and email-link login (padded to their
// minimum duration), security alerts and honeypot routes. See the README for
// what is not included.
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Benchmarks;
using Tasselli.Detection.AspNetCore;
using Tasselli.Detection.EntityFrameworkCore;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
BenchHost.Configure(builder);
IdentityBench.AddServices(
    builder,
    identity =>
    {
        identity.LoginMethods = LoginMethods.Password | LoginMethods.EmailLink;
        identity.Password.ResetEnabled = true;
    }
);
builder.Services.AddTasselliOneTimeIntentStore<BenchDbContext>();
builder.Services.AddTasselliOneTimeIntents();
builder.Services.AddSingleton<IPasswordResetMailer, NullMailer>();
builder.Services.AddSingleton<IEmailLinkLoginMailer, NullMailer>();

string connection =
    Environment.GetEnvironmentVariable("BENCH_DB")
    ?? "Host=127.0.0.1;Port=55432;Username=postgres;Database=tasselli_bench;Maximum Pool Size=200";
builder.Services.AddDbContextFactory<DetectionDbContext>(
    (provider, options) =>
        options
            .UseNpgsql(connection)
            .AddInterceptors(provider.GetRequiredService<CommandCounter>())
);
byte[] detectionKey = Convert.FromBase64String(
    Environment.GetEnvironmentVariable("BENCH_DETECTION_KEY")
        ?? "YmVuY2gtZGV0ZWN0aW9uLWtleS1ub3QtYS1zZWNyZXQtMDE="
);
builder.Services.AddTasselliSecurityAlerts<DetectionDbContext>(options =>
    options.Key = [.. detectionKey]
);
builder.Services.AddSingleton<ISecurityAlertSink, NullSink>();

WebApplication app = builder.Build();
app.UseForwardedHeaders();
// The address comes from the trusted forwarded header, but the bench keeps
// TrustedClientAddress off so honeypot hits never spend the login budgets of
// the generator's addresses between scenarios.
app.UseTasselliHoneypots(options => options.TrustedClientAddress = false);
app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
IdentityBench.MapRoutes(app);

if (args.Length >= 1 && args[0] == "seed")
{
    int seeded = await IdentityBench.RunAsync(app, args);
    await using (
        DetectionDbContext detection = await app
            .Services.GetRequiredService<IDbContextFactory<DetectionDbContext>>()
            .CreateDbContextAsync()
    )
    {
        // The detection tables live in their own schema of the bench
        // database; EnsureCreated would skip them once the identity tables
        // exist.
        try
        {
            await detection.GetService<IRelationalDatabaseCreator>().CreateTablesAsync();
        }
        catch (Npgsql.PostgresException e) when (e.SqlState == "42P07")
        {
            Console.WriteLine("detection tables exist");
        }
    }
    return seeded;
}
return await IdentityBench.RunAsync(app, args);

internal sealed class DetectionDbContext(DbContextOptions<DetectionDbContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.AddTasselliSecurityAlertTables("detection");
}

// The mailers only enqueue in a real host; the bench drops the message.
internal sealed class NullMailer : IPasswordResetMailer, IEmailLinkLoginMailer
{
    public Task SendAsync(PasswordResetLink link, CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task SendAsync(EmailLoginLink link, CancellationToken cancellationToken) =>
        Task.CompletedTask;
}

internal sealed class NullSink : ISecurityAlertSink
{
    public string Name => "bench";

    public Task DeliverAsync(SecurityAlert alert, CancellationToken cancellationToken) =>
        Task.CompletedTask;
}
