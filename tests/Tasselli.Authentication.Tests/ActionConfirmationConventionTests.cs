using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// Options, registration prerequisites, the endpoint convention's checks and
// the fold of the effective requirement. The filter is tested over HTTP.
public sealed class ActionConfirmationConventionTests
{
    private static readonly TimeSpan Five = TimeSpan.FromMinutes(5);

    public static TheoryData<
        string,
        Action<TasselliActionConfirmationOptions>
    > OutOfBounds =>
        new()
        {
            {
                "challenge below",
                o => o.ChallengeLifetime = TimeSpan.FromSeconds(59)
            },
            {
                "challenge above",
                o => o.ChallengeLifetime = TimeSpan.FromMinutes(16)
            },
            {
                "ticket below",
                o => o.TicketLifetime = TimeSpan.FromSeconds(29)
            },
            {
                "ticket above",
                o => o.TicketLifetime = TimeSpan.FromMinutes(11)
            },
            { "attempts below", o => o.MaximumAttempts = 0 },
            { "attempts above", o => o.MaximumAttempts = 11 },
            { "challenges below", o => o.ChallengesPerWindow = 0 },
            { "challenges above", o => o.ChallengesPerWindow = 201 },
            {
                "window below",
                o => o.ChallengeWindow = TimeSpan.FromSeconds(59)
            },
            {
                "window above",
                o =>
                    o.ChallengeWindow =
                        TimeSpan.FromDays(1) + TimeSpan.FromSeconds(1)
            },
            { "cooldown below", o => o.Cooldown = TimeSpan.FromSeconds(59) },
            {
                "cooldown above",
                o => o.Cooldown = TimeSpan.FromDays(1) + TimeSpan.FromSeconds(1)
            },
            { "batch below", o => o.MaximumBatchSize = 0 },
            { "batch above", o => o.MaximumBatchSize = 101 },
            { "payload below", o => o.MaximumPayloadBytes = 1023 },
            { "payload above", o => o.MaximumPayloadBytes = 64 * 1024 + 1 },
            { "retention below", o => o.Retention = TimeSpan.FromMinutes(59) },
            {
                "retention above",
                o =>
                    o.Retention =
                        TimeSpan.FromDays(30) + TimeSpan.FromSeconds(1)
            },
            { "ticket header empty", o => o.TicketHeader = "" },
            { "ticket header underscore", o => o.TicketHeader = "X_Ticket" },
            { "ticket header long", o => o.TicketHeader = new string('a', 65) },
            {
                "key header space",
                o => o.OperationKeyHeader = "Idempotency Key"
            },
            {
                "headers equal",
                o => o.OperationKeyHeader = o.TicketHeader.ToUpperInvariant()
            },
            {
                "ticket is the expected header",
                o => o.TicketHeader = "x-tasselli-action-expected"
            },
            {
                "key is the expected header",
                o => o.OperationKeyHeader = "X-Tasselli-Action-Expected"
            },
        };

    [Fact]
    public void DefaultsAreValidAndBoundsAreInclusive()
    {
        Assert.True(new TasselliActionConfirmationOptions().IsValid());
        Assert.True(
            new TasselliActionConfirmationOptions
            {
                ChallengeLifetime = TimeSpan.FromMinutes(1),
                TicketLifetime = TimeSpan.FromSeconds(30),
                MaximumAttempts = 1,
                ChallengesPerWindow = 1,
                ChallengeWindow = TimeSpan.FromMinutes(1),
                Cooldown = TimeSpan.FromMinutes(1),
                MaximumBatchSize = 1,
                MaximumPayloadBytes = 1024,
                Retention = TimeSpan.FromHours(1),
            }.IsValid()
        );
        Assert.True(
            new TasselliActionConfirmationOptions
            {
                ChallengeLifetime = TimeSpan.FromMinutes(15),
                TicketLifetime = TimeSpan.FromMinutes(10),
                MaximumAttempts = 10,
                ChallengesPerWindow = 200,
                ChallengeWindow = TimeSpan.FromDays(1),
                Cooldown = TimeSpan.FromDays(1),
                MaximumBatchSize = 100,
                MaximumPayloadBytes = 64 * 1024,
                Retention = TimeSpan.FromDays(30),
            }.IsValid()
        );
    }

    [Theory]
    [MemberData(nameof(OutOfBounds), DisableDiscoveryEnumeration = true)]
    public void AValueOutOfBoundsIsInvalid(
        string name,
        Action<TasselliActionConfirmationOptions> change
    )
    {
        Assert.NotNull(name);
        var options = new TasselliActionConfirmationOptions();
        change(options);
        Assert.False(options.IsValid());
    }

    [Fact]
    public async Task StartFailsWhenOptionsAreOutOfBounds()
    {
        await using WebApplication app = Bare(services =>
            services.AddTasselliActionConfirmation(options =>
                options.MaximumAttempts = 0
            )
        );
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                app.StartAsync()
            );
        Assert.Contains(
            "Invalid Tasselli action confirmation configuration.",
            error.Failures
        );
    }

    [Fact]
    public async Task StartNamesEveryMissingPrerequisite()
    {
        await using WebApplication none = Bare(services =>
            services.AddTasselliActionConfirmation()
        );
        string[] failures =
        [
            .. (
                await Assert.ThrowsAsync<OptionsValidationException>(() =>
                    none.StartAsync()
                )
            ).Failures,
        ];
        foreach (
            string name in new[]
            {
                "AddStrongAuthentication",
                "AddTasselliSessionHttp",
                "AddTasselliAssurance",
                "AddTasselliIdentity",
            }
        )
        {
            Assert.Contains(
                $"Call {name} with AddTasselliActionConfirmation.",
                failures
            );
        }
        Assert.Contains(
            "Register an IActionConfirmationStore, for example AddTasselliActionConfirmationStore, with AddTasselliActionConfirmation.",
            failures
        );

        // Each registration satisfies exactly its own message.
        await using WebApplication strong = Bare(services =>
        {
            services.AddStrongAuthentication(options =>
            {
                options.Authority = "cloud";
                options.Issuer = "Test";
            });
            services.AddTasselliActionConfirmation();
        });
        failures =
        [
            .. (
                await Assert.ThrowsAsync<OptionsValidationException>(() =>
                    strong.StartAsync()
                )
            ).Failures,
        ];
        Assert.DoesNotContain(
            "Call AddStrongAuthentication with AddTasselliActionConfirmation.",
            failures
        );
        Assert.Contains(
            "Call AddTasselliSessionHttp with AddTasselliActionConfirmation.",
            failures
        );

        await using WebApplication assurance = Bare(services =>
        {
            services.AddTasselliAssurance();
            services.AddTasselliActionConfirmation();
        });
        failures =
        [
            .. (
                await Assert.ThrowsAsync<OptionsValidationException>(() =>
                    assurance.StartAsync()
                )
            ).Failures,
        ];
        Assert.DoesNotContain(
            "Call AddTasselliAssurance with AddTasselliActionConfirmation.",
            failures
        );
        Assert.Contains(
            "Call AddTasselliIdentity with AddTasselliActionConfirmation.",
            failures
        );
    }

    [Fact]
    public void ActionNamesAreOneToSixtyFourOfLowercaseLettersDigitsDotsAndHyphens()
    {
        foreach (
            string name in new[]
            {
                "",
                "Project.Delete",
                "project delete",
                "project_delete",
                new string('a', 65),
            }
        )
        {
            Assert.Throws<ArgumentException>(() =>
                Builder().MapPost("/a", () => "ok").Confirm(name)
            );
        }
        _ = Builder().MapPost("/a", () => "ok").Confirm("project.delete-2");
        _ = Builder().MapPost("/b", () => "ok").Confirm(new string('a', 64));
    }

    [Fact]
    public void BothDelegatesAreRequired()
    {
        foreach (bool describe in new[] { true, false })
        {
            Assert.Throws<ArgumentException>(() =>
                Builder()
                    .MapPost("/a", () => "ok")
                    .RequireTasselliActionConfirmation("a", policy =>
                    {
                        Stubs(policy);
                        if (describe)
                        {
                            policy.Describe = null;
                        }
                        else
                        {
                            policy.Resolve = null;
                        }
                    })
            );
        }
        Assert.Throws<ArgumentException>(() =>
            Builder()
                .MapPost("/a", () => "ok")
                .RequireTasselliActionConfirmation("a", policy =>
                {
                    Stubs(policy);
                    policy.Phrase = (ActionPhrase)9;
                })
        );
    }

    [Fact]
    public void ADeclaredActionCarriesItsNameAndACopyOfThePolicy()
    {
        WebApplication app = Builder();
        ActionConfirmationPolicy? captured = null;
        app.MapPost("/a", () => "ok")
            .RequireTasselliActionConfirmation("project.delete", policy =>
            {
                Stubs(policy);
                policy.Phrase = ActionPhrase.DisplayName;
                policy.Assurance = new(
                    AuthenticationAssurance.MultiFactor,
                    Five
                );
                captured = policy;
            });
        // The host keeps a reference and changes it later.
        captured!.Phrase = ActionPhrase.None;
        captured.Assurance = null;

        TasselliActionConfirmationMetadata metadata = Endpoints(app)
            .Single()
            .Metadata.GetRequiredMetadata<TasselliActionConfirmationMetadata>();
        Assert.Equal("project.delete", metadata.Action);
        Assert.Equal(ActionPhrase.DisplayName, metadata.Policy.Phrase);
        Assert.Equal(
            new AssuranceRequirement(AuthenticationAssurance.MultiFactor, Five),
            metadata.Policy.Assurance
        );
    }

    [Fact]
    public void OneActionPerEndpointWhereverItIsDeclared()
    {
        WebApplication twice = Builder();
        twice.MapPost("/a", () => "ok").Confirm("one").Confirm("two");
        Assert.Contains(
            "more than one action",
            Assert
                .Throws<InvalidOperationException>(() => Endpoints(twice))
                .Message
        );

        WebApplication grouped = Builder();
        grouped
            .MapGroup("/g")
            .Confirm("group.action")
            .MapPost("/a", () => "ok")
            .Confirm("endpoint.action");
        Assert.Contains(
            "more than one action",
            Assert
                .Throws<InvalidOperationException>(() => Endpoints(grouped))
                .Message
        );
    }

    [Fact]
    public void AcceptTasselliStepUpOnTheEndpointOrAGroupIsRefused()
    {
        WebApplication onEndpoint = Builder();
        onEndpoint
            .MapPost("/a", () => "ok")
            .AcceptTasselliStepUp()
            .Confirm("a");
        Assert.Contains(
            "AcceptTasselliStepUp",
            Assert
                .Throws<InvalidOperationException>(() => Endpoints(onEndpoint))
                .Message
        );

        // The accept-only entry comes after the action here.
        WebApplication afterwards = Builder();
        afterwards
            .MapPost("/a", () => "ok")
            .Confirm("a")
            .AcceptTasselliStepUp();
        Assert.Throws<InvalidOperationException>(() => Endpoints(afterwards));

        WebApplication onGroup = Builder();
        onGroup
            .MapGroup("/g")
            .AcceptTasselliStepUp()
            .MapPost("/a", () => "ok")
            .Confirm("a");
        Assert.Throws<InvalidOperationException>(() => Endpoints(onGroup));

        // RequireTasselliAssurance does not bring AcceptTasselliStepUp.
        WebApplication required = Builder();
        required
            .MapGroup("/g")
            .RequireTasselliAssurance(AuthenticationAssurance.Primary, Five)
            .MapPost("/a", () => "ok")
            .Confirm("a");
        Assert.Single(Endpoints(required));
    }

    [Fact]
    public void AnMvcEndpointIsRefused()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Services.AddTasselliActionConfirmation();
        builder
            .Services.AddControllers()
            .AddApplicationPart(typeof(AssuranceProbeController).Assembly);
        WebApplication app = builder.Build();
        app.MapControllers().Confirm("mvc.action");
        Assert.Contains(
            "minimal API",
            Assert
                .Throws<InvalidOperationException>(() => Endpoints(app))
                .Message
        );
    }

    [Fact]
    public void AnEndpointThatAnswersASafeMethodIsRefused()
    {
        // A safe method carries no CSRF header, so a page of a sibling site
        // could spend the person's challenge window.
        foreach (
            Action<WebApplication> map in new Action<WebApplication>[]
            {
                app => app.MapGet("/a", () => "ok").Confirm("a"),
                app => app.MapMethods("/a", ["HEAD"], () => "ok").Confirm("a"),
                app =>
                    app.MapMethods("/a", ["post", "get"], () => "ok")
                        .Confirm("a"),
                app => app.Map("/a", () => "ok").Confirm("a"),
            }
        )
        {
            WebApplication app = Builder();
            map(app);
            Assert.Contains(
                "GET",
                Assert
                    .Throws<InvalidOperationException>(() => Endpoints(app))
                    .Message
            );
        }
        WebApplication unsafeMethods = Builder();
        unsafeMethods
            .MapMethods("/a", ["POST", "PUT"], () => "ok")
            .Confirm("a");
        Assert.Single(Endpoints(unsafeMethods));
    }

    [Fact]
    public void AnEndpointWhoseDataSourceSkipsTheFiltersIsRefused()
    {
        // The metadata would land and make the assurance wrapper stand aside
        // with no filter to enforce anything.
        WebApplication app = Builder();
        var source = new BareDataSource(app.Services);
        ((IEndpointRouteBuilder)app).DataSources.Add(source);
        source
            .Confirm("bare")
            .RequireTasselliAssurance(AuthenticationAssurance.Primary, Five);
        Assert.Contains(
            "endpoint filters",
            Assert
                .Throws<InvalidOperationException>(() => Endpoints(app))
                .Message
        );
    }

    [Fact]
    public void ThePolicyAgeIsAtMostStepUpMaximumAge()
    {
        foreach (
            (TimeSpan age, bool allowed) in new[]
            {
                (TimeSpan.FromMinutes(5), true),
                (TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1), false),
            }
        )
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.Services.AddTasselliActionConfirmation();
            builder.Services.Configure<TasselliIdentityOptions>(options =>
                options.StepUpMaximumAge = Five
            );
            WebApplication app = builder.Build();
            app.MapPost("/a", () => "ok")
                .RequireTasselliActionConfirmation("a", policy =>
                {
                    Stubs(policy);
                    policy.Assurance = new(
                        AuthenticationAssurance.Primary,
                        age
                    );
                });
            if (allowed)
            {
                Assert.Single(Endpoints(app));
            }
            else
            {
                Assert.Contains(
                    "StepUpMaximumAge",
                    Assert
                        .Throws<InvalidOperationException>(() => Endpoints(app))
                        .Message
                );
            }
        }
    }

    [Fact]
    public void TheConventionNeedsTheRegistration()
    {
        WebApplication app = WebApplication.CreateBuilder().Build();
        app.MapPost("/a", () => "ok").Confirm("a");
        Assert.Contains(
            "AddTasselliActionConfirmation",
            Assert
                .Throws<InvalidOperationException>(() => Endpoints(app))
                .Message
        );
        Assert.Contains(
            "AddTasselliActionConfirmation",
            Assert
                .Throws<InvalidOperationException>(() =>
                    app.UseTasselliActionConfirmation()
                )
                .Message
        );
    }

    [Fact]
    public void TheMiddlewareIsAddedOnceAndRaisesTheCapabilityFlag()
    {
        WebApplication app = Builder();
        Type state = typeof(TasselliActionConfirmation).Assembly.GetType(
            "Tasselli.Authentication.AspNetCore.ActionConfirmationState",
            throwOnError: true
        )!;
        PropertyInfo ready = state.GetProperty(
            "PipelineReady",
            BindingFlags.NonPublic | BindingFlags.Instance
        )!;
        object singleton = app.Services.GetRequiredService(state);
        Assert.False((bool)ready.GetValue(singleton)!);

        app.UseTasselliActionConfirmation();

        Assert.True((bool)ready.GetValue(singleton)!);
        Assert.Contains(
            "once",
            Assert
                .Throws<InvalidOperationException>(() =>
                    app.UseTasselliActionConfirmation()
                )
                .Message
        );
    }

    [Fact]
    public void TheLimitSignalMemoryStaysBoundedWithinAnHour()
    {
        Type type = typeof(TasselliActionConfirmation).Assembly.GetType(
            "Tasselli.Authentication.AspNetCore.ActionConfirmationState",
            throwOnError: true
        )!;
        object state = Activator.CreateInstance(type, nonPublic: true)!;
        MethodInfo claim = type.GetMethod(
            "TryClaimSignal",
            BindingFlags.NonPublic | BindingFlags.Instance
        )!;
        var limits = (System.Collections.ICollection)
            type.GetField(
                        "_claims",
                        BindingFlags.NonPublic | BindingFlags.Instance
                    )!
                .GetValue(state)!;
        var now = new DateTimeOffset(2026, 1, 1, 10, 0, 0, TimeSpan.Zero);
        bool Claim(string subject) =>
            (bool)claim.Invoke(state, ["rule", subject, "a", now])!;

        Assert.True(Claim("subject-0"));
        Assert.False(Claim("subject-0"));
        for (int index = 1; index <= 10_500; index++)
        {
            Assert.True(Claim("subject-" + index));
            Assert.True(limits.Count <= 10_000);
        }
    }

    [Fact]
    public void TheEffectiveRequirementFoldsThePolicyTheGroupsAndTheHostPolicy()
    {
        WebApplication app = Builder();
        RouteGroupBuilder group = app.MapGroup("/g")
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(3),
                allowElevation: true
            );
        group
            .MapPost("/a", () => "ok")
            .RequireTasselliAssurance(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(4),
                allowElevation: false
            )
            .RequireTasselliActionConfirmation("a", policy =>
            {
                Stubs(policy);
                policy.Assurance = new(AuthenticationAssurance.Primary, Five);
                policy.AllowElevation = true;
            });
        group
            .MapPost("/b", () => "ok")
            .RequireTasselliActionConfirmation("b", policy =>
            {
                Stubs(policy);
                policy.Assurance = new(AuthenticationAssurance.Primary, Five);
                policy.AllowElevation = true;
            });
        group
            .MapPost("/c", () => "ok")
            .RequireTasselliActionConfirmation("c", Stubs);
        AuthenticationPolicy host = HostPolicy(
            AuthenticationAssurance.PhishingResistant,
            TimeSpan.FromMinutes(2)
        );

        Endpoint[] endpoints = Endpoints(app);
        // Group, endpoint and policy: the strictest of the three levels with
        // the shortest age, and one entry that refuses elevation.
        Assert.Equal(
            (
                new AssuranceRequirement(
                    AuthenticationAssurance.MultiFactor,
                    TimeSpan.FromMinutes(3)
                ),
                false
            ),
            Effective(
                endpoints.Single(Named("a")),
                HostPolicy(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromMinutes(10)
                )
            )
        );
        // The group and the policy allow elevation, so the result does.
        Assert.Equal(
            (
                new AssuranceRequirement(
                    AuthenticationAssurance.PhishingResistant,
                    TimeSpan.FromMinutes(2)
                ),
                true
            ),
            Effective(endpoints.Single(Named("b")), host)
        );
        // No policy requirement: the group's still applies with the host's.
        Assert.Equal(
            (
                new AssuranceRequirement(
                    AuthenticationAssurance.PhishingResistant,
                    TimeSpan.FromMinutes(2)
                ),
                true
            ),
            Effective(endpoints.Single(Named("c")), host)
        );
    }

    [Fact]
    public void WithNoDeclaredRequirementTheHostPolicyDoesNotApply()
    {
        WebApplication app = Builder();
        app.MapPost("/a", () => "ok").Confirm("a");
        Assert.Equal(
            (null, false),
            Effective(
                Endpoints(app).Single(),
                HostPolicy(
                    AuthenticationAssurance.MultiFactor,
                    TimeSpan.FromMinutes(1)
                )
            )
        );
    }

    [Fact]
    public void TheFoldTakesTheStrictestLevelTheShortestAgeAndElevationOnlyWhenAllAllow()
    {
        var primaryTen = new AssuranceRequirement(
            AuthenticationAssurance.Primary,
            TimeSpan.FromMinutes(10)
        );
        var multiOne = new AssuranceRequirement(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(1)
        );
        var phishingFive = new AssuranceRequirement(
            AuthenticationAssurance.PhishingResistant,
            Five
        );

        Assert.Equal(
            (null, false),
            AssuranceFold.Fold([(null, true), (null, false)])
        );
        Assert.Equal(
            (
                new AssuranceRequirement(
                    AuthenticationAssurance.PhishingResistant,
                    TimeSpan.FromMinutes(1)
                ),
                true
            ),
            AssuranceFold.Fold([
                (primaryTen, true),
                (multiOne, true),
                (phishingFive, true),
            ])
        );
        // An entry without a requirement neither tightens nor vetoes.
        Assert.Equal(
            (multiOne, true),
            AssuranceFold.Fold([(null, false), (multiOne, true)])
        );
        Assert.False(
            AssuranceFold
                .Fold([(primaryTen, true), (multiOne, false)])
                .AllowElevation
        );
    }

    [Fact]
    public void TheHostPolicyJoinsTheFoldOnlyWhenSomethingIsDeclared()
    {
        var primaryFive = new AssuranceRequirement(
            AuthenticationAssurance.Primary,
            Five
        );

        Assert.Equal(
            (null, false),
            AssuranceFold.Effective(
                [(null, true)],
                HostPolicy(AuthenticationAssurance.MultiFactor, Five)
            )
        );
        // The host level is stricter, its age is shorter.
        Assert.Equal(
            (
                new AssuranceRequirement(
                    AuthenticationAssurance.MultiFactor,
                    TimeSpan.FromMinutes(2)
                ),
                true
            ),
            AssuranceFold.Effective(
                [(primaryFive, true)],
                HostPolicy(
                    AuthenticationAssurance.MultiFactor,
                    TimeSpan.FromMinutes(2)
                )
            )
        );
        // The host policy never vetoes elevation, and never relaxes.
        Assert.Equal(
            (primaryFive, false),
            AssuranceFold.Effective(
                [(primaryFive, false)],
                HostPolicy(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromDays(1)
                )
            )
        );
        // Levels the requirement type cannot hold.
        Assert.Equal(
            (primaryFive, true),
            AssuranceFold.Effective(
                [(primaryFive, true)],
                HostPolicy(
                    AuthenticationAssurance.None,
                    TimeSpan.FromSeconds(1)
                )
            )
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            AssuranceFold
                .Effective(
                    [(primaryFive, true)],
                    HostPolicy(AuthenticationAssurance.Recovery, Five)
                )
                .Requirement!.Level
        );
        // A host age below the type's floor is raised to it.
        Assert.Equal(
            TimeSpan.FromSeconds(10),
            AssuranceFold
                .Effective(
                    [(primaryFive, true)],
                    HostPolicy(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromSeconds(1)
                    )
                )
                .Requirement!.MaximumAge
        );
    }

    internal static WebApplication Bare(Action<IServiceCollection> services)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        services(builder.Services);
        return builder.Build();
    }

    internal static void Stubs(ActionConfirmationPolicy policy)
    {
        policy.Describe = _ => new ActionRequest(
            [new ActionTarget("project", "1")],
            ActionPayload.Create()
        );
        policy.Resolve = (_, _, _) => ValueTask.FromResult<ActionState?>(null);
    }

    private static WebApplication Builder()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Services.AddTasselliActionConfirmation();
        return builder.Build();
    }

    private static Func<Endpoint, bool> Named(string action) =>
        endpoint =>
            endpoint
                .Metadata.GetMetadata<TasselliActionConfirmationMetadata>()
                ?.Action == action;

    private static Endpoint[] Endpoints(WebApplication app) =>
        [
            .. ((IEndpointRouteBuilder)app).DataSources.SelectMany(source =>
                source.Endpoints
            ),
        ];

    private static AuthenticationPolicy HostPolicy(
        AuthenticationAssurance level,
        TimeSpan age
    ) =>
        new(
            StrongAuthenticationMethods.Primary,
            level,
            false,
            false,
            age,
            "test"
        );

    // Internal in a package without InternalsVisibleTo: reached by name.
    private static (AssuranceRequirement?, bool) Effective(
        Endpoint endpoint,
        AuthenticationPolicy host
    ) =>
        ((AssuranceRequirement?, bool))
            typeof(TasselliAssurance)
                .GetMethod(
                    "EffectiveRequirement",
                    BindingFlags.NonPublic | BindingFlags.Static
                )!
                .Invoke(null, [endpoint, host])!;

    // Runs the conventions but builds the endpoint without its filters.
    private sealed class BareDataSource(IServiceProvider services)
        : EndpointDataSource,
            IEndpointConventionBuilder
    {
        private readonly List<Action<EndpointBuilder>> _conventions = [];
        private readonly List<Action<EndpointBuilder>> _finally = [];

        public override IReadOnlyList<Endpoint> Endpoints
        {
            get
            {
                var builder = new RouteEndpointBuilder(
                    context => context.Response.WriteAsync("effect"),
                    RoutePatternFactory.Parse("/bare"),
                    0
                )
                {
                    ApplicationServices = services,
                };
                builder.Metadata.Add(
                    typeof(BareDataSource).GetMethod(
                        nameof(Handle),
                        BindingFlags.NonPublic | BindingFlags.Static
                    )!
                );
                builder.Metadata.Add(new HttpMethodMetadata(["POST"]));
                foreach (Action<EndpointBuilder> convention in _conventions)
                {
                    convention(builder);
                }
                foreach (Action<EndpointBuilder> convention in _finally)
                {
                    convention(builder);
                }
                return [builder.Build()];
            }
        }

        public void Add(Action<EndpointBuilder> convention) =>
            _conventions.Add(convention);

        public void Finally(Action<EndpointBuilder> finallyConvention) =>
            _finally.Add(finallyConvention);

        public override IChangeToken GetChangeToken() =>
            NullChangeToken.Singleton;

        private static string Handle() => "effect";
    }
}

internal static class ActionConfirmationConventions
{
    internal static TBuilder Confirm<TBuilder>(
        this TBuilder builder,
        string action
    )
        where TBuilder : IEndpointConventionBuilder =>
        builder.RequireTasselliActionConfirmation(
            action,
            ActionConfirmationConventionTests.Stubs
        );
}
