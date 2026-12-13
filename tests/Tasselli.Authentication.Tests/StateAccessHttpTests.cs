using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The access member of /state: its wire shape, when it is absent, what the
// reason reveals and what a missing or untrusted gate leaves.
public sealed partial class SessionHttpTests
{
    private const string Inside = "198.51.100.7";
    private const string Outside = "203.0.113.9";
    private const string NoAccess = "{\"zone\":null,\"reason\":null}";
    private const string InOffice =
        "{\"zone\":{\"id\":\"office\",\"displayName\":\"Office\"},\"reason\":null}";

    [Fact]
    public async Task AStateWithoutAccessHasNoAccessMemberAndOtherwiseTheSameMembers()
    {
        await using var plain = new HttpFixture();
        await StartIdentityAsync(plain, Admitted(plain));
        Caller caller = await Caller.LoginAsync(plain, SessionProfile.Native);
        JsonElement without = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.False(without.TryGetProperty("access", out _));

        await using var host = new HttpFixture();
        var peer = new AccessPeer { Address = Inside };
        await StartStateAccessAsync(host, peer);
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement with = await ValueAsync(
            await other.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            [
                .. without
                    .EnumerateObject()
                    .Select(member => member.Name)
                    .Order(StringComparer.Ordinal),
            ],
            [
                .. with.EnumerateObject()
                    .Where(member => member.Name != "access")
                    .Select(member => member.Name)
                    .Order(StringComparer.Ordinal),
            ]
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AStateInsideAHostZoneNamesItAndNothingMore(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartStateAccessAsync(host, new AccessPeer { Address = Inside });
        Caller caller = await Caller.LoginAsync(host, profile);
        (JsonElement state, string text) = await StateAsync(caller);

        Assert.Equal(InOffice, state.GetProperty("access").GetRawText());
        // No network, address or rule detail on the wire.
        Assert.DoesNotContain("198.51.100", text, StringComparison.Ordinal);
        Assert.DoesNotContain("tenant-deny", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(Outside)]
    [InlineData(null)]
    public async Task AStateOutsideEveryZoneOrWithoutAnAddressHasNoZone(
        string? address
    )
    {
        await using var host = new HttpFixture();
        await StartStateAccessAsync(host, new AccessPeer { Address = address });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        (JsonElement state, _) = await StateAsync(caller);

        Assert.Equal(NoAccess, state.GetProperty("access").GetRawText());
    }

    [Fact]
    public async Task TheReasonNeedsATenantAndARefusedEntry()
    {
        await using var host = new HttpFixture();
        var peer = new AccessPeer { Address = Outside };
        await StartStateAccessAsync(
            host,
            peer,
            rules: [EntryRule(AccessOutcome.Deny)],
            tenants: true
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // The same refused address, read without a tenant: no reason.
        Assert.Equal(
            NoAccess,
            (await StateAsync(caller)).State.GetProperty("access").GetRawText()
        );
        Assert.Equal(
            "{\"zone\":null,\"reason\":\"outsideZone\"}",
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );

        peer.Address = Inside;
        Assert.Equal(
            InOffice,
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );

        // A tenant the person does not belong to is refused before any
        // policy is read, and says nothing about the policy.
        peer.Address = Outside;
        using HttpResponseMessage stranger = await caller.SendAsync(
            Identity + "/state?tenantId=other"
        );
        Assert.Equal(HttpStatusCode.Forbidden, stranger.StatusCode);
        string body = await stranger.Content.ReadAsStringAsync();
        Assert.Contains(
            "Authentication.AccessDenied",
            body,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("outsideZone", body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "unknownAddress")]
    [InlineData(Outside, "outsideZone")]
    public async Task TheReasonSeparatesAnUnknownAddressFromOneOutsideTheZone(
        string? address,
        string reason
    )
    {
        await using var host = new HttpFixture();
        await StartStateAccessAsync(
            host,
            new AccessPeer { Address = address },
            rules: [EntryRule(AccessOutcome.Deny)],
            tenants: true
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            reason,
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetProperty("reason")
                .GetString()
        );
    }

    [Fact]
    public async Task ARuleWithoutAZoneConditionGivesTheRuleReason()
    {
        await using var host = new HttpFixture();
        await StartStateAccessAsync(
            host,
            new AccessPeer { Address = Inside },
            rules:
            [
                EntryRule(AccessOutcome.Deny) with
                {
                    Zone = ZoneCondition.Any,
                    ZoneId = null,
                },
            ],
            tenants: true
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "{\"zone\":{\"id\":\"office\",\"displayName\":\"Office\"},\"reason\":\"rule\"}",
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );
    }

    [Fact]
    public async Task ACountryRefusalGivesTheCountryReasonAndNoCountry()
    {
        await using var host = new HttpFixture();
        string country = "IT";
        AccessPeer peer = new() { Address = Inside };
        await StartStateAccessAsync(
            host,
            peer,
            tenants: true,
            configure: options => options.Countries = new([], ["IT"]),
            more: services =>
                services.AddSingleton<ICountryResolver>(
                    new AccessPolicyTestSupport.FakeResolver(_ =>
                        ValueTask.FromResult<string?>(country)
                    )
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Assert.Equal(
            InOffice,
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );

        // The country of an address is cached, so the next lookup comes from
        // another address of the same zone.
        country = "DE";
        peer.Address = "198.51.100.8";
        (JsonElement state, string text) = await StateAsync(caller, "acme");
        Assert.Equal(
            "{\"zone\":{\"id\":\"office\",\"displayName\":\"Office\"},\"reason\":\"country\"}",
            state.GetProperty("access").GetRawText()
        );
        Assert.DoesNotContain("\"DE\"", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task APolicyThatCannotBeReadGivesNoReasonAndStillAnswers()
    {
        await using var host = new HttpFixture();
        bool down = false;
        AccessPeer peer = new() { Address = Inside };
        await StartStateAccessAsync(
            host,
            peer,
            tenants: true,
            configure: options => options.Countries = new([], ["IT"]),
            more: services =>
                services.AddSingleton<ICountryResolver>(
                    new AccessPolicyTestSupport.FakeResolver(_ =>
                        down
                            ? throw new InvalidOperationException(
                                "resolver down"
                            )
                            : ValueTask.FromResult<string?>("IT")
                    )
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // The cache holds the address of the login, so a failed lookup
        // needs another address of the same zone.
        down = true;
        peer.Address = "198.51.100.8";
        Assert.Equal(
            InOffice,
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );
    }

    [Theory]
    [InlineData(AccessOutcome.RequireMultiFactor)]
    [InlineData(AccessOutcome.RequireFreshStepUp)]
    public async Task AFactorRuleRefusesOnlyASessionBelowMultiFactor(
        AccessOutcome outcome
    )
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = Admitted(host);
        facts.Tenants["acme"] = new("acme", []);
        await StartStateAccessAsync(
            host,
            new AccessPeer { Address = Outside },
            rules: [EntryRule(outcome)],
            facts: facts
        );

        Caller primary = await Caller.LoginAsync(host, SessionProfile.Native);
        Assert.Equal(
            "outsideZone",
            (await StateAsync(primary, "acme"))
                .State.GetProperty("access")
                .GetProperty("reason")
                .GetString()
        );

        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host, primary);
        Caller strong = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );
        Assert.Equal(
            NoAccess,
            (await StateAsync(strong, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );
    }

    [Fact]
    public async Task AnUntrustedGateLeavesNeitherZoneNorReason()
    {
        await using var host = new HttpFixture();
        var peer = new AccessPeer { Address = Inside };
        await StartStateAccessAsync(
            host,
            peer,
            rules:
            [
                EntryRule(AccessOutcome.Deny) with
                {
                    Zone = ZoneCondition.Any,
                    ZoneId = null,
                },
            ],
            tenants: true
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // An original-for header makes the peer untrustworthy: the entry
        // would answer 503 and does not refuse, so there is no reason.
        peer.OriginalFor = true;
        Assert.Equal(
            NoAccess,
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );
    }

    [Fact]
    public async Task AMissingGateLeavesNeitherZoneNorReasonAndDoesNotRefuse()
    {
        await using var host = new HttpFixture();
        // The gate runs on every route but /state, which is not an
        // evaluation point and must still answer.
        await StartStateAccessAsync(
            host,
            new AccessPeer { Address = Inside },
            rules:
            [
                EntryRule(AccessOutcome.Deny) with
                {
                    Zone = ZoneCondition.Any,
                    ZoneId = null,
                },
            ],
            tenants: true,
            configure: options => options.AutoInstallGate = false,
            more: services =>
                services.AddSingleton<IStartupFilter, GateExceptStateFilter>()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            NoAccess,
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetRawText()
        );
    }

    [Fact]
    public async Task TheReasonReadsTheRolesOfTheHostsOwnPrincipalSource()
    {
        await using var host = new HttpFixture();
        await StartStateAccessAsync(
            host,
            new AccessPeer { Address = Inside },
            rules:
            [
                EntryRule(AccessOutcome.Deny) with
                {
                    Zone = ZoneCondition.Any,
                    ZoneId = null,
                    SubjectRoles = ["contractor"],
                },
            ],
            tenants: true,
            more: services =>
                services.AddScoped<ISessionPrincipalSource>(
                    provider => new ContractorPrincipals(
                        ActivatorUtilities.CreateInstance<TasselliSessionPrincipalSource>(
                            provider
                        )
                    )
                )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        // The role comes from the session's principal, as at the tenant
        // entry points, and never from the identity facts.
        Assert.Equal(
            "rule",
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetProperty("reason")
                .GetString()
        );
    }

    [Fact]
    public async Task AHostsOwnEvaluatorIsAskedForTheReasonWithoutATenant()
    {
        await using var host = new HttpFixture();
        ConcurrentQueue<AccessRequest> asked = new();
        await StartStateAccessAsync(
            host,
            new AccessPeer { Address = Inside },
            tenants: true,
            more: services =>
                services.AddScoped<IAccessPolicyEvaluator>(_ => new EntryDenier(
                    asked
                ))
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "rule",
            (await StateAsync(caller, "acme"))
                .State.GetProperty("access")
                .GetProperty("reason")
                .GetString()
        );
        AccessRequest entry = Assert.Single(asked, request =>
            request.Point == AccessPoint.TenantEntry
        );
        Assert.Null(entry.TenantId);
        Assert.Empty(entry.TenantRoles);
    }

    private static AccessRule EntryRule(AccessOutcome outcome) =>
        new(
            outcome switch
            {
                AccessOutcome.Deny => "entry-deny",
                AccessOutcome.RequireMultiFactor => "entry-mfa",
                _ => "entry-fresh",
            },
            AccessPoint.TenantEntry,
            outcome
        )
        {
            Zone = ZoneCondition.OutsideZone,
            ZoneId = "office",
            StepUpMaximumAge =
                outcome == AccessOutcome.RequireFreshStepUp
                    ? TimeSpan.FromMinutes(1)
                    : null,
        };

    private static async Task<(JsonElement State, string Text)> StateAsync(
        Caller caller,
        string? tenantId = null
    )
    {
        using HttpResponseMessage response = await caller.SendAsync(
            Identity
                + "/state"
                + (tenantId is null ? "" : "?tenantId=" + tenantId)
        );
        string text = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, text);
        using var json = JsonDocument.Parse(text);
        return (json.RootElement.GetProperty("value").Clone(), text);
    }

    // One office zone, the given host rules, and the socket peer the test
    // moves between requests.
    private static Task StartStateAccessAsync(
        HttpFixture host,
        AccessPeer peer,
        ImmutableArray<AccessRule>? rules = null,
        bool tenants = false,
        IdentityFactsSource? facts = null,
        Action<TasselliAccessOptions>? configure = null,
        Action<IServiceCollection>? more = null
    )
    {
        facts ??= Admitted(host);
        if (tenants)
        {
            facts.Tenants["acme"] = new("acme", []);
        }
        return StartIdentityAsync(host, facts, more: services =>
        {
            services.AddSingleton<IStartupFilter>(new AccessPeerFilter(peer));
            services.AddScoped<IAccessPolicyStore, NoAccessStore>();
            more?.Invoke(services);
            services.AddTasselliAccess(options =>
            {
                options.AddressSource = ClientAddressSource.SocketPeer;
                options.HostZones =
                [
                    new NetworkZone("office", "Office", ["198.51.100.0/24"]),
                ];
                options.HostRules = rules ?? [];
                configure?.Invoke(options);
            });
        });
    }

    // The Tasselli principals with one more role.
    private sealed class ContractorPrincipals(ISessionPrincipalSource inner)
        : ISessionPrincipalSource
    {
        public async Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) =>
            await inner.ResolveAsync(subject, applicationId, cancellationToken)
                is { } principal
                ? principal with
                {
                    Roles = [.. principal.Roles, "contractor"],
                }
                : null;
    }

    // A host's own evaluator: a Deny for the rule of a tenant entry, an
    // Allow everywhere else.
    private sealed class EntryDenier(ConcurrentQueue<AccessRequest> asked)
        : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        )
        {
            asked.Enqueue(request);
            return ValueTask.FromResult(
                request.Point == AccessPoint.TenantEntry
                    ? new AccessDecision(
                        AccessOutcome.Deny,
                        "entry-deny",
                        null,
                        AccessReason.Rule,
                        null
                    )
                    : AccessDecision.Allowed
            );
        }
    }

    private sealed class GateExceptStateFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                app.UseWhen(
                    http =>
                        !http.Request.Path.StartsWithSegments(
                            Identity + "/state"
                        ),
                    branch => branch.UseTasselliAccessGate()
                );
                next(app);
            };
    }
}
