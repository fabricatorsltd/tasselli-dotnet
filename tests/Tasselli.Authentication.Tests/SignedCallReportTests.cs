using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The log, the metrics, the signals and the audit actor of a receiver.
public sealed class SignedCallReportTests : IAsyncLifetime, IAsyncDisposable
{
    private const string Target = "/orders/secret-path?q=secret-query";

    private readonly SignedCallReceiverFixture _host = new();

    public Task InitializeAsync() => Task.CompletedTask;

    Task IAsyncLifetime.DisposeAsync() => DisposeAsync().AsTask();

    public ValueTask DisposeAsync() => _host.DisposeAsync();

    [Fact]
    public async Task Each_call_has_one_entry_and_one_count()
    {
        using var meter = new Measurements(_host.Edge);
        await _host.StartAsync();
        string id = SignedCallFormat.NewRequestId();
        Dictionary<string, string> good = _host.Sign(Target, requestId: id);
        string key = good["Signature-Input"].Split('"')[17];

        await _host.SendAsync(Target, good);
        await _host.SendAsync(
            Target,
            _host.Sign(Target, age: TimeSpan.FromSeconds(90))
        );
        await _host.SendAsync(Target, _host.Sign(Target, receiver: "other"));
        await _host.SendAsync(Target, _host.Sign(Target, context: "{}"));
        await _host.SendAsync("/orders/changed", good);
        await _host.SendAsync(Target, good, method: "DELETE");
        await _host.SendAsync(Target, good, plain: true);
        await _host.SendAsync(Target);

        Assert.Equal(
            [
                $"Signed call {id} of {_host.Edge} with the key {key} from 127.0.0.1 was verified.",
            ],
            _host
                .Logs.Of(LogLevel.Information)
                .Where(entry =>
                    entry.StartsWith("Signed call ", StringComparison.Ordinal)
                )
        );
        Assert.Equal(
            [
                .. (
                    (string[])
                        [
                            "age",
                            "receiver",
                            "context",
                            "signature",
                            "method",
                            "https",
                        ]
                ).Select(reason =>
                    $"A request was refused as a signed call: {reason}. Caller {_host.Edge}, key {key}, from 127.0.0.1."
                ),
                "A request was refused as a signed call: unsigned. Caller unknown, key unknown, from 127.0.0.1.",
            ],
            _host.Logs.Of(LogLevel.Warning)
        );
        Assert.Equal(
            [
                "verified",
                "age",
                "receiver",
                "context",
                "signature",
                "method",
                "https",
            ],
            meter.Outcomes
        );
        // Only of a call whose signature is right.
        Assert.Equal([0L, 90L, 0L, 0L], meter.Ages);
    }

    [Fact]
    public async Task Nothing_in_the_reports_names_the_person_or_the_target()
    {
        await _host.StartAsync();
        Dictionary<string, string> good = _host.Sign(
            Target,
            context: """{"channel":"secret-channel"}"""
        );
        await _host.SendAsync(Target, good);
        await _host.SendAsync(Target + "x", good);
        await _host.SendAsync(
            Target,
            _host.Sign(Target, age: TimeSpan.FromHours(1))
        );

        string text = string.Join(
            '\n',
            Enum.GetValues<LogLevel>()
                .SelectMany(_host.Logs.Of)
                .Concat(
                    _host.Signals.All.Select(signal =>
                        signal.Detail + signal.SubjectKey
                    )
                )
        );
        Assert.Equal(2, _host.Signals.All.Length);
        Assert.All(
            (string[])
                [
                    "secret",
                    SignedCallReceiverFixture.User.ToString("D"),
                    SignedCallReceiverFixture.Account,
                    good["Signature"],
                    good["X-Tasselli-Context"],
                    "PRIVATE",
                ],
            hidden =>
                Assert.DoesNotContain(hidden, text, StringComparison.Ordinal)
        );
        Assert.Equal(
            "[signed call edge 1]",
            new SignedCall(
                "edge",
                "1",
                new AuthenticationSubject("example", Guid.NewGuid()),
                "acct"
            ).ToString()
        );
    }

    [Fact]
    public async Task A_caller_that_is_not_configured_counts_as_unknown()
    {
        const string name = "somebody-else";
        using var meter = new Measurements(name);
        await _host.StartAsync();

        await _host.SendAsync(
            Target,
            _host.Sign(Target, key: SignedCallReceiverFixture.NewKey(name))
        );

        Assert.Contains(
            "Caller somebody-else, key somebody-else/",
            Assert.Single(_host.Logs.Of(LogLevel.Warning)),
            StringComparison.Ordinal
        );
        Assert.Empty(meter.Outcomes);
        SecuritySignal signal = Assert.Single(_host.Signals.All);
        Assert.Equal("tasselli.signed-call.invalid", signal.Rule);
        Assert.Contains("caller unknown ", signal.Detail);
    }

    [Fact]
    public async Task The_start_logs_the_ids_of_the_keys()
    {
        await _host.StartAsync();

        string entry = Assert.Single(
            _host.Logs.Of(LogLevel.Information),
            text => text.Contains("use these keys", StringComparison.Ordinal)
        );
        Assert.Contains(_host.KeyOf(_host.Edge).KeyId, entry);
        Assert.Contains(_host.KeyOf(_host.Other).KeyId, entry);
    }

    [Fact]
    public async Task A_signal_comes_once_an_hour_for_each_caller_and_sender()
    {
        var clock = new StepClock();
        _host.Clock = clock;
        await _host.StartAsync();
        SignedCallReports reports =
            _host.Services.GetRequiredService<SignedCallReports>();
        SignedCallParameters edge = Sent(_host.Edge);
        SignedCallParameters other = Sent(_host.Other);

        for (int index = 0; index < 3; index++)
        {
            reports.Refused(From("10.0.0.1"), "signature", edge);
            reports.Refused(From("10.0.0.1"), "unknown-key", edge);
            reports.Refused(From("10.0.0.2"), "signature", edge);
            reports.Refused(From("10.0.0.1"), "signature", other);
            reports.Refused(From("10.0.0.1"), "age", edge);
        }
        foreach (
            string silent in (string[])
                [
                    "unsigned",
                    "malformed",
                    "https",
                    "method",
                    "body",
                    "receiver",
                    "context",
                ]
        )
        {
            reports.Refused(From("10.0.0.9"), silent, edge);
        }

        Assert.Equal(
            [
                ("tasselli.signed-call.invalid", "Medium", "ip:10.0.0.1"),
                ("tasselli.signed-call.invalid", "Medium", "ip:10.0.0.2"),
                ("tasselli.signed-call.invalid", "Medium", "ip:10.0.0.1"),
                ("tasselli.signed-call.stale", "Low", "ip:10.0.0.1"),
            ],
            _host.Signals.All.Select(signal =>
                (
                    signal.Rule,
                    signal.Severity.ToString(),
                    signal.SourcePartition!
                )
            )
        );

        clock.Advance(TimeSpan.FromMinutes(59));
        reports.Refused(From("10.0.0.1"), "signature", edge);
        Assert.Equal(4, _host.Signals.All.Length);
        clock.Advance(TimeSpan.FromMinutes(1));
        reports.Refused(From("10.0.0.1"), "signature", edge);
        Assert.Equal(5, _host.Signals.All.Length);
    }

    [Fact]
    public async Task Addresses_of_one_ipv6_network_are_one_sender()
    {
        await _host.StartAsync();
        SignedCallReports reports =
            _host.Services.GetRequiredService<SignedCallReports>();

        for (int index = 1; index < 9; index++)
        {
            reports.Refused(
                From("fd00:1:2:3::" + index),
                "unknown-key",
                Sent(_host.Edge)
            );
        }
        reports.Refused(From("fd00:1:2:4::1"), "unknown-key", Sent(_host.Edge));

        Assert.Equal(
            ["ip:fd00:1:2:3::/64", "ip:fd00:1:2:4::/64"],
            _host.Signals.All.Select(signal => signal.SourcePartition)
        );
    }

    [Fact]
    public async Task A_flood_of_senders_neither_grows_nor_hides_a_rule()
    {
        var clock = new StepClock();
        _host.Clock = clock;
        await _host.StartAsync();
        SignedCallReports reports =
            _host.Services.GetRequiredService<SignedCallReports>();
        for (int index = 0; index < SignedCallReports.MaximumSenders; index++)
        {
            reports.Refused(
                From($"10.1.{index / 256}.{index % 256}"),
                "signature",
                Sent(_host.Edge)
            );
        }
        int before = _host.Signals.All.Length;

        for (int index = 0; index < 10; index++)
        {
            reports.Refused(
                From("10.2.0." + index),
                "signature",
                Sent(_host.Edge)
            );
            reports.Refused(From("10.2.0." + index), "age", Sent(_host.Edge));
        }

        Assert.Equal(SignedCallReports.MaximumSenders, before);
        Assert.Equal(
            ["tasselli.signed-call.invalid", "tasselli.signed-call.stale"],
            _host.Signals.All[before..].Select(signal => signal.Rule)
        );

        // After an hour there is room again.
        clock.Advance(TimeSpan.FromHours(1));
        reports.Refused(From("10.3.0.1"), "signature", Sent(_host.Edge));
        reports.Refused(From("10.3.0.2"), "signature", Sent(_host.Edge));
        Assert.Equal(before + 4, _host.Signals.All.Length);
    }

    [Fact]
    public async Task The_person_of_the_call_is_the_audit_actor()
    {
        var before = new Source();
        _host.Before = services =>
            services
                .AddSingleton<IAuditScope, AuditScope>()
                .AddSingleton<IAuditActorSource>(before)
                .AddTasselliAuditSignedCallActor()
                .AddTasselliAuditSignedCallActor();
        _host.Map = app =>
            app.MapGet(
                    "/orders",
                    async (IAuditActorSource source, IAuditScope scope) =>
                    {
                        AuditActor? actor = await source.GetCurrentAsync(
                            default
                        );
                        using IDisposable nested = scope.Begin(
                            new AuditReason("orders.read")
                        );
                        return string.Join(
                            '|',
                            [
                                actor?.SubjectKey,
                                actor?.Kind,
                                actor?.ContextKey,
                                scope.Current?.CorrelationId,
                            ]
                        );
                    }
                )
                .RequireSignedCall(_host.Edge);
        await _host.StartAsync();
        string id = SignedCallFormat.NewRequestId();

        SignedCallResponse response = await _host.SendAsync(
            "/orders",
            _host.Sign("/orders", requestId: id)
        );

        Assert.Equal(200, response.Status);
        string key = AuthenticationRules.SubjectKey(
            new("example", SignedCallReceiverFixture.User)
        );
        Assert.Contains(
            $"{key}|User|{SignedCallReceiverFixture.Account}|{id}",
            response.Body,
            StringComparison.Ordinal
        );
        // Outside a call the earlier source answers.
        Assert.Same(
            before.Actor,
            await _host
                .Services.GetRequiredService<IAuditActorSource>()
                .GetCurrentAsync(default)
        );
    }

    [Fact]
    public async Task Without_the_audit_actor_nothing_opens_a_scope()
    {
        _host.Before = services =>
            services.AddSingleton<IAuditScope, AuditScope>();
        _host.Map = app =>
            app.MapGet("/orders", (IAuditScope scope) =>
                    scope.Current is null ? "none" : "open"
                )
                .RequireSignedCall(_host.Edge);
        await _host.StartAsync();

        SignedCallResponse response = await _host.SendAsync(
            "/orders",
            _host.Sign("/orders")
        );

        Assert.Contains("none", response.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_earlier_audit_source_keeps_its_registration()
    {
        foreach (
            Action<IServiceCollection> add in (Action<IServiceCollection>[])
                [
                    services =>
                        services.AddSingleton<IAuditActorSource, Source>(),
                    services =>
                        services.AddSingleton<IAuditActorSource>(
                            _ => new Source()
                        ),
                ]
        )
        {
            var services = new ServiceCollection();
            add(services);
            services.AddTasselliAuditSignedCallActor();
            await using ServiceProvider provider =
                services.BuildServiceProvider();
            Assert.NotNull(
                await provider
                    .GetRequiredService<IAuditActorSource>()
                    .GetCurrentAsync(default)
            );
        }
        await using ServiceProvider none = new ServiceCollection()
            .AddTasselliAuditSignedCallActor()
            .BuildServiceProvider();
        Assert.Null(
            await none.GetRequiredService<IAuditActorSource>()
                .GetCurrentAsync(default)
        );
    }

    private static DefaultHttpContext From(string address)
    {
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = IPAddress.Parse(address);
        return http;
    }

    private static SignedCallParameters Sent(string caller) =>
        new(1, caller + "/x", "1");

    private sealed class Source : IAuditActorSource
    {
        public AuditActor Actor { get; } = new("job", AuditActorKind.Service);

        public ValueTask<AuditActor?> GetCurrentAsync(
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<AuditActor?>(Actor);
    }

    // The two instruments, for one caller: other tests run at the same time.
    private sealed class Measurements : IDisposable
    {
        private readonly MeterListener _listener = new();
        private readonly ConcurrentQueue<(
            string Name,
            long Value,
            string Outcome
        )> _all = new();

        public string[] Outcomes =>
            [
                .. _all.Where(item =>
                        item.Name == "tasselli.signed_calls.requests"
                    )
                    .Select(item => item.Outcome),
            ];

        public long[] Ages =>
            [
                .. _all.Where(item => item.Name == "tasselli.signed_calls.age")
                    .Select(item => item.Value),
            ];

        public Measurements(string caller)
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == "Tasselli.Authentication")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (instrument, value, tags, _) =>
                {
                    Dictionary<string, object?> named = new(tags.ToArray());
                    if (named.GetValueOrDefault("caller") as string == caller)
                    {
                        _all.Enqueue(
                            (
                                instrument.Name,
                                value,
                                named.GetValueOrDefault("outcome") as string
                                    ?? ""
                            )
                        );
                    }
                }
            );
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();
    }
}
