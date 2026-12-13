using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.RememberedFactorHttpTests;

namespace Tasselli.Integrations.Tests;

// The counters are process wide, so the tests of this class run alone.
[Collection(AccessMetricsCollection.Name)]
public sealed partial class ZoneStepUpHttpTests
{
    private const string Used = "relaxation=zone_step_up,result=used";
    private const string Moved = "operation=access_evaluated";

    [Fact]
    public async Task TheLongerAgeIsCountedOnceAndItsRowCarriesTheClockOfTheHost()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));
        using RelaxationCounters counters = new();

        Assert.Null(await CodeAsync(client, "/age/hour"));

        Assert.Equal(1, counters.Count(RelaxationCounters.Relaxations, Used));
        AuthenticationAuditAccessRecord row = Assert.Single(
            await RowsAsync(host)
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        long ticks = await context
            .Set<AuthenticationAuditRecord>()
            .Where(audit => audit.Id == row.AuditId)
            .Select(audit => audit.OccurredUtcTicks)
            .SingleAsync();
        TimeSpan apart =
            host.F.Clock.GetUtcNow() - new DateTimeOffset(ticks, TimeSpan.Zero);
        Assert.InRange(apart, TimeSpan.Zero, TimeSpan.FromMinutes(1));
    }

    [Fact]
    public async Task ARowThatCouldNotBeWrittenIsCountedLoggedAndWrittenByTheNextRequest()
    {
        AccessPeer peer = new() { Address = Inside };
        using CapturedLogs logs = new();
        await using LoginHost host = await StartZoneAsync(
            peer,
            more: services => services.AddSingleton<ILoggerProvider>(logs)
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(30));
        using RelaxationCounters counters = new();
        await MoveAuditAsync(host, away: true);

        using (
            HttpResponseMessage failed = await client.PostAsync(
                "/age/hour",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, failed.StatusCode);
        }

        Assert.Equal(1, counters.Count(RelaxationCounters.AuditErrors, Moved));
        Assert.Contains(logs.Errors, entry =>
            entry.Contains("could not be written", StringComparison.Ordinal)
        );
        // The failed attempt left the hour free: the next request writes.
        await MoveAuditAsync(host, away: false);
        Assert.Null(await CodeAsync(client, "/age/hour"));
        Assert.Single(await RowsAsync(host));
    }

    [Fact]
    public async Task AnElevationWindowOfARememberedSessionNeverGetsTheLongerAge()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            zone: options => options.MaximumAge = TimeSpan.FromHours(2),
            identity: options =>
            {
                options.StepUpMaximumAge = TimeSpan.FromMinutes(5);
                options.ElevationLifetime = TimeSpan.FromMinutes(15);
            },
            remembered: true
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        client.Headers.Remove(Header);
        await AgeAsync(host, client, TimeSpan.FromMinutes(20));
        await ElevateAsync(host, client, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(7));

        // Opened inside the zone it began in, seven minutes old against
        // five: a session that proved a factor itself would pass.
        Assert.Equal(AgeCode, await CodeAsync(client, "/age/elevated"));
        Assert.Empty(await RowsAsync(host));
    }

    [Fact]
    public async Task AnElevationWindowDoesNotLetASessionForgetEveryDevice()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartZoneAsync(
            peer,
            identity: options =>
            {
                options.StepUpMaximumAge = TimeSpan.FromMinutes(5);
                options.ElevationLifetime = TimeSpan.FromMinutes(15);
            },
            remembered: true
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        await AgeAsync(host, client, TimeSpan.FromMinutes(20));
        await ElevateAsync(host, client, totp);

        using HttpResponseMessage response = await client.DeleteAsync(
            Identity + "/remembered-factors/all"
        );

        // The route asks for a factor of its own in the last five minutes.
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task AnAuthorityThatDeniesTheStepUpAnswers403AndNeverChecksTheAge()
    {
        AccessPeer peer = new() { Address = Inside };
        Denial denial = new();
        await using LoginHost host = await StartZoneAsync(
            peer,
            more: services =>
                services.AddScoped<IStrongAuthenticationAuthority>(
                    provider => new DenyingAuthority(
                        denial,
                        new TasselliHttpAuthenticationAuthority(
                            provider.GetRequiredService<IHttpContextAccessor>(),
                            provider.GetRequiredService<TasselliAuthenticationPolicy>()
                        )
                    )
                )
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        denial.On = true;

        using HttpResponseMessage response = await client.PostAsync(
            "/age/hour",
            new { }
        );

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(
            "Authentication.AccessDenied",
            await ErrorCodeAsync(response)
        );
    }

    // ---- /state -----------------------------------------------------------

    [Fact]
    public async Task StateAdvertisesNothingForATenantWhoseStepUpRuleIsNotAllow()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartTenantsAsync(
            peer,
            tenantRule: new AccessRule(
                "tenant-mfa",
                AccessPoint.StepUp,
                AccessOutcome.RequireMultiFactor
            )
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);

        Assert.Empty(await RelaxationsAsync(client, "opted"));
    }

    [Fact]
    public async Task StateAdvertisesNothingWhenThePolicyCannotBeRead()
    {
        AccessPeer peer = new() { Address = Inside };
        StepUpBreaker breaker = new();
        await using LoginHost host = await StartZoneAsync(
            peer,
            more: services =>
                services.AddScoped<IAccessPolicyEvaluator>(provider =>
                    breaker.Over(
                        provider.GetRequiredService<AccessPolicyEvaluator>()
                    )
                )
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await SignInAsync(host, totp);
        breaker.Broken = true;

        Assert.Empty(await RelaxationsAsync(client));
    }

    // ---- Support ----------------------------------------------------------

    // The audit table is out of the way, or back where it was.
    private static async Task MoveAuditAsync(LoginHost host, bool away)
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        await context.Database.ExecuteSqlRawAsync(
            away
                ? "ALTER TABLE authentication_audit_access RENAME TO authentication_audit_access_away"
                : "ALTER TABLE authentication_audit_access_away RENAME TO authentication_audit_access"
        );
    }

    // The Error entries of the loggers of the host.
    private sealed class CapturedLogs : ILoggerProvider
    {
        private readonly ConcurrentQueue<string> _errors = new();

        public IReadOnlyCollection<string> Errors => _errors;

        public ILogger CreateLogger(string categoryName) =>
            new Capture(_errors);

        public void Dispose() { }

        private sealed class Capture(ConcurrentQueue<string> errors) : ILogger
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
                if (logLevel == LogLevel.Error)
                {
                    errors.Enqueue(formatter(state, exception));
                }
            }
        }
    }

    private sealed class Denial
    {
        public bool On { get; set; }
    }

    // The authority of the identity routes, which refuses the policy of a
    // step-up once told to.
    private sealed class DenyingAuthority(
        Denial denial,
        IStrongAuthenticationAuthority inner
    ) : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => inner.GetActorAsync(cancellationToken);

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) =>
            denial.On && operation == AuthenticationOperation.StepUp
                ? throw new StrongAuthenticationException(
                    "Authentication.AccessDenied"
                )
                : inner.AuthorizeAsync(
                    actor,
                    subject,
                    operation,
                    cancellationToken
                );
    }

    // A host evaluator over the built-in one that fails the StepUp point once
    // told to.
    private sealed class StepUpBreaker
    {
        public bool Broken { get; set; }

        public IAccessPolicyEvaluator Over(AccessPolicyEvaluator inner) =>
            new Breaking(this, inner);

        private sealed class Breaking(
            StepUpBreaker owner,
            AccessPolicyEvaluator inner
        ) : IAccessPolicyEvaluator
        {
            public ValueTask<AccessDecision> EvaluateAsync(
                AccessRequest request,
                CancellationToken cancellationToken
            ) =>
                owner.Broken && request.Point == AccessPoint.StepUp
                    ? throw new InvalidOperationException("The policy is down.")
                    : inner.EvaluateAsync(request, cancellationToken);
        }
    }
}
