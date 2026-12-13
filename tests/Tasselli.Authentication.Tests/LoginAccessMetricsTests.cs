using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

// The meter is process wide, so a test that counts decisions runs alone.
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class AccessMetricsCollection
{
    public const string Name = "Process-wide access metrics";
}

// RFC 0002, Audit and detection: the metrics count every decision, once per
// point and step.
[Collection(AccessMetricsCollection.Name)]
public sealed class LoginAccessMetricsTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ALoginDecisionIsCountedOnceOnTheLoginPoint(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = "203.0.113.50" };
        await using LoginHost host = await LoginHost.StartAsync(
            services: LoginAccessHttpTests.Access(peer, AccessOutcome.Deny)
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        var counted = new ConcurrentQueue<(string Point, string Outcome)>();
        using MeterListener listener = Listen(counted);

        using HttpResponseMessage denied = await client.LoginAsync();

        Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
        // The password service and the login flow both asked; the decision
        // is one. The route's own Anonymous check is another point.
        Assert.Single(counted, entry => entry.Point == "login");
        Assert.Contains(("login", "deny"), counted);
        Assert.Contains(("anonymous", "allow"), counted);
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ALoginPolicyThatCannotBeReadIsCountedOnceOnTheLoginPoint(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = "203.0.113.50" };
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
            {
                LoginAccessHttpTests.Access(peer, AccessOutcome.Deny)(services);
                services.AddScoped<IAccessPolicyEvaluator>(
                    provider => new LoginBreaker(
                        provider.GetRequiredService<AccessPolicyEvaluator>()
                    )
                );
            }
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        var counted = new ConcurrentQueue<(string Point, string Outcome)>();
        using MeterListener listener = Listen(counted);

        using HttpResponseMessage refused = await client.LoginAsync();

        Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        // The outage is the only Login decision of the request: no subject
        // decision follows it. The route's Anonymous check counts its own.
        Assert.Equal(
            ("login", "unavailable"),
            Assert.Single(counted, entry => entry.Point == "login")
        );
        Assert.Single(counted, entry => entry.Point == "anonymous");
    }

    private static MeterListener Listen(
        ConcurrentQueue<(string Point, string Outcome)> counted
    )
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meter) =>
            {
                if (instrument.Name == "tasselli.access.decisions")
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, state) =>
            {
                string? point = null;
                string? outcome = null;
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag.Key == "point")
                    {
                        point = tag.Value as string;
                    }
                    else if (tag.Key == "outcome")
                    {
                        outcome = tag.Value as string;
                    }
                }
                counted.Enqueue((point ?? "", outcome ?? ""));
            }
        );
        listener.Start();
        return listener;
    }

    // The Login policy cannot be read; every other point can.
    private sealed class LoginBreaker(AccessPolicyEvaluator inner)
        : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) =>
            request.Point == AccessPoint.Login
                ? throw new InvalidOperationException("policy store down")
                : inner.EvaluateAsync(request, cancellationToken);
    }
}
