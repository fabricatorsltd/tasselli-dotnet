using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Push.Tests;

public sealed class PushSenderTests
{
    [Theory]
    [InlineData(PushPlatform.Apple)]
    [InlineData(PushPlatform.Google)]
    public async Task The_target_is_asked_before_every_attempt_and_may_change(
        PushPlatform platform
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(number == 1 ? new Answer(503) : Answer.Ok);
        int asked = 0;
        PushTarget? target()
        {
            string value = ++asked == 1 ? "aaaa" : "bbbb";
            return platform == PushPlatform.Apple
                ? PushTarget.ForApple(value, ApplePushEnvironment.Production)
                : PushTarget.ForFirebaseToken(value);
        }

        await host.SendAsync(
            platform == PushPlatform.Apple
                ? host.Apple(target)
                : host.Google(target)
        );

        Assert.Equal(2, asked);
        Assert.Contains(
            "bbbb",
            host.Providers.Sends[1].Path + host.Providers.Sends[1].Body,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(PushPlatform.Apple, 1)]
    [InlineData(PushPlatform.Apple, 2)]
    [InlineData(PushPlatform.Google, 1)]
    [InlineData(PushPlatform.Google, 2)]
    public async Task A_null_target_stops_the_push(
        PushPlatform platform,
        int atAttempt
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (_, _) => Task.FromResult(new Answer(500));
        int asked = 0;
        PushTarget? target() =>
            ++asked == atAttempt ? null
            : platform == PushPlatform.Apple
                ? PushTarget.ForApple("aaaa", ApplePushEnvironment.Production)
            : PushTarget.ForFirebaseToken("aaaa");

        PushResult result = await host.SendAsync(
            platform == PushPlatform.Apple
                ? host.Apple(target)
                : host.Google(target)
        );

        Assert.Equal(new PushResult(PushOutcome.Stopped), result);
        Assert.Equal(atAttempt - 1, host.Providers.Sends.Count);
    }

    [Theory]
    [InlineData("before")]
    [InlineData("exchange")]
    [InlineData("callback")]
    [InlineData("between")]
    public async Task No_attempt_starts_once_the_push_has_expired(string when)
    {
        await using PushHost host = await PushHost.StartAsync();
        var pastIt = TimeSpan.FromSeconds(1);
        int asked = 0;
        PushRequest request = host.Google(() =>
        {
            asked++;
            if (when == "callback")
            {
                host.Clock.Advance(pastIt);
            }
            return PushTarget.ForFirebaseToken("aaaa");
        });
        request = Longer(request, pastIt);
        if (when == "before")
        {
            host.Clock.Advance(pastIt);
        }
        if (when == "exchange")
        {
            host.Providers.OnExchange = _ =>
            {
                host.Clock.Advance(pastIt);
                return Task.FromResult(Answer.Access("access"));
            };
        }
        host.Providers.OnSend = (_, _) =>
        {
            host.Clock.Advance(pastIt);
            return Task.FromResult(new Answer(500));
        };

        PushResult result = await host.SendAsync(request);

        Assert.Equal(new PushResult(PushOutcome.Expired), result);
        Assert.Equal(when == "between" ? 1 : 0, host.Providers.Sends.Count);
        Assert.Equal(when == "before" ? 0 : 1, host.Providers.Exchanges.Count);
        Assert.Equal(when is "before" or "exchange" ? 0 : 1, asked);
    }

    [Fact]
    public async Task A_hanging_attempt_is_tried_again_within_the_budget()
    {
        await using PushHost host = await PushHost.StartAsync();
        var never = new TaskCompletionSource<Answer>();
        host.Providers.OnSend = (_, _) => never.Task;

        Task<PushResult> send = host.SendAsync(
            Budget(host.Apple(), TimeSpan.FromSeconds(2.5))
        );
        await host.Providers.NextSendAsync();
        host.Clock.Advance(TimeSpan.FromSeconds(1.25));
        await host.Providers.NextSendAsync();
        Assert.False(send.IsCompleted);
        host.Clock.Advance(TimeSpan.FromSeconds(1.25));

        Assert.Equal(new PushResult(PushOutcome.Failed, "timeout"), await send);
        Assert.Equal(2, host.Providers.Sends.Count);
    }

    [Fact]
    public async Task The_budget_includes_the_access_token()
    {
        await using PushHost host = await PushHost.StartAsync();
        var held = new TaskCompletionSource<Answer>();
        host.Providers.OnExchange = _ => held.Task;

        Task<PushResult> send = host.SendAsync(
            Budget(host.Google(), TimeSpan.FromSeconds(2.5))
        );
        await host.Providers.NextExchangeAsync();
        host.Clock.Advance(TimeSpan.FromSeconds(2.5));

        Assert.Equal(new PushResult(PushOutcome.Failed, "timeout"), await send);
        Assert.Empty(host.Providers.Sends);
        held.SetResult(Answer.Access("late"));
    }

    [Fact]
    public async Task The_cancellation_of_the_caller_throws()
    {
        await using PushHost host = await PushHost.StartAsync();
        var never = new TaskCompletionSource<Answer>();
        host.Providers.OnSend = (_, _) => never.Task;
        using var caller = new CancellationTokenSource();

        Task<PushResult> send = host.Sender.SendAsync(
            host.Apple(),
            caller.Token
        );
        await host.Providers.NextSendAsync();
        await caller.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => send);
    }

    [Fact]
    public async Task A_redirect_is_not_followed()
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (_, _) => Task.FromResult(new Answer(307));

        PushResult result = await host.SendAsync(host.Apple());

        Assert.Equal(PushOutcome.Failed, result.Outcome);
        Assert.Single(host.Providers.Sends);
    }

    [Fact]
    public async Task An_oversized_answer_and_a_word_that_is_not_one_stay_out()
    {
        await using PushHost host = await PushHost.StartAsync();
        string long_ = new('x', 70 * 1024);
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(
                Answer.Apple(400, number == 1 ? long_ : "secret 123")
            );

        PushResult oversized = await host.SendAsync(host.Apple());
        PushResult odd = await host.SendAsync(host.Apple());

        Assert.Equal(new PushResult(PushOutcome.Failed, "unknown"), oversized);
        Assert.Equal(new PushResult(PushOutcome.Failed, "unknown"), odd);
        Assert.DoesNotContain("123", host.Logs.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_app_or_a_platform_that_is_not_configured_fails()
    {
        await using PushHost host = await PushHost.StartAsync(
            (_, options) => options.Apps["main"].Google = null
        );
        PushRequest apple = host.Apple();

        PushResult unknown = await host.SendAsync(
            new()
            {
                App = "nobody",
                Platform = apple.Platform,
                Payload = apple.Payload,
                ExpiresAt = apple.ExpiresAt,
                Target = apple.Target,
            }
        );
        PushResult platform = await host.SendAsync(host.Google());

        var expected = new PushResult(PushOutcome.Failed, "app_not_configured");
        Assert.Equal(expected, unknown);
        Assert.Equal(expected, platform);
        Assert.All(host.Logs.Entries, entry =>
            Assert.Equal(LogLevel.Error, entry.Level)
        );
    }

    [Theory]
    [InlineData("[]", null, 10)]
    [InlineData("not json", null, 10)]
    [InlineData("""{"n":1}""", null, 10)]
    [InlineData("""{"n":"1"}""", "", 10)]
    [InlineData("""{"n":"1"}""", "two words", 10)]
    [InlineData("""{"n":"1"}""", null, 0)]
    [InlineData("""{"n":"1"}""", null, 301)]
    public async Task A_request_that_cannot_be_right_throws(
        string payload,
        string? collapseId,
        int budget
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        PushRequest request = host.Google();

        await Assert.ThrowsAnyAsync<ArgumentException>(() =>
            host.SendAsync(
                new()
                {
                    App = request.App,
                    Platform = request.Platform,
                    Payload = payload,
                    ExpiresAt = request.ExpiresAt,
                    CollapseId = collapseId,
                    Budget = TimeSpan.FromSeconds(budget),
                    Target = request.Target,
                }
            )
        );
        Assert.Empty(host.Providers.Exchanges);
    }

    [Fact]
    public async Task A_target_of_the_other_platform_throws()
    {
        await using PushHost host = await PushHost.StartAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.SendAsync(
                host.Apple(() => PushTarget.ForFirebaseToken("aaaa"))
            )
        );

        Assert.Empty(host.Providers.Sends);
    }

    [Theory]
    [InlineData("")]
    [InlineData("zz")]
    [InlineData("ab/cd")]
    public void A_value_that_is_not_a_target_is_refused_without_quoting_it(
        string value
    )
    {
        ArgumentException apple = Assert.Throws<ArgumentException>(() =>
            PushTarget.ForApple(value, ApplePushEnvironment.Production)
        );
        Assert.Throws<ArgumentException>(() =>
            PushTarget.ForFirebaseToken($"{value}\n")
        );

        Assert.Equal(
            "An Apple device token is hexadecimal. (Parameter 'deviceToken')",
            apple.Message
        );
    }

    [Fact]
    public async Task No_secret_reaches_a_log_a_text_or_an_activity()
    {
        List<string> activities = [];
        using var listener = new ActivityListener
        {
            // The activities of the fake servers are not ours.
            ShouldListenTo = source =>
                !source.Name.StartsWith(
                    "Microsoft.AspNetCore",
                    StringComparison.Ordinal
                ),
            Sample = (ref _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
            {
                lock (activities)
                {
                    activities.Add(
                        $"{activity.DisplayName} {string.Join(' ', activity.TagObjects)}"
                    );
                }
            },
        };
        ActivitySource.AddActivityListener(listener);
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnExchange = number =>
            Task.FromResult(
                number == 1
                    ? new Answer(null)
                    : Answer.Access("ya29.secret-access-token")
            );
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(
                (number % 3) switch
                {
                    1 => new Answer(null),
                    2 => new Answer(400, """{"reason":"BadDeviceToken"}"""),
                    _ => Answer.Google(403, "SENDER_ID_MISMATCH"),
                }
            );
        PushRequest apple = host.Apple();
        PushRequest google = host.Google();

        List<object> texts =
        [
            await host.SendAsync(apple),
            await host.SendAsync(google),
            await host.SendAsync(apple),
            apple,
            google,
            PushTarget.ForApple(
                host.AppleToken,
                ApplePushEnvironment.Production
            ),
            PushTarget.ForFirebaseToken(host.GoogleToken),
            host.App(),
            host.App().Apple!,
            host.App().Google!,
            host.Key(),
            new PushOptions(),
        ];

        string seen = string.Join(
            '\n',
            [host.Logs.Text, .. texts.Select(x => x.ToString()), .. activities]
        );
        string[] secrets =
        [
            host.AppleToken,
            host.GoogleToken,
            "ya29.secret-access-token",
            host.AppleKey.ExportPkcs8PrivateKeyPem().Split('\n')[1],
            host.GoogleKey.ExportPkcs8PrivateKeyPem().Split('\n')[1],
            .. host.Providers.Sends.Select(x => x.Bearer),
            .. host.Providers.Exchanges.Select(x => x.Body.Split('=')[^1]),
        ];
        Assert.NotEmpty(host.Logs.Entries);
        Assert.All(secrets, secret =>
            Assert.DoesNotContain(
                secret,
                seen,
                StringComparison.OrdinalIgnoreCase
            )
        );
    }

    [Fact]
    public async Task Sends_are_counted_by_platform_and_outcome_only()
    {
        List<string> counted = [];
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meter) =>
            {
                if (instrument.Meter.Name == "Tasselli.Push")
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) =>
            {
                lock (counted)
                {
                    counted.Add(
                        $"{instrument.Name} {string.Join(' ', tags.ToArray())}"
                    );
                }
            }
        );
        listener.Start();
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(Answer.Apple(410, "Unregistered"));

        await host.SendAsync(host.Apple());

        // Other tests count on the same meter.
        lock (counted)
        {
            Assert.Contains(
                "tasselli.push.sends [platform, apple] [outcome, gone]",
                counted
            );
            Assert.All(counted, line =>
                Assert.Matches(
                    @"^tasselli\.push\.sends \[platform, \w+\] \[outcome, \w+\]$",
                    line
                )
            );
        }
    }

    [Theory]
    [InlineData("no apps")]
    [InlineData("empty app")]
    [InlineData("team")]
    [InlineData("bundle")]
    [InlineData("no key")]
    [InlineData("key id")]
    [InlineData("public key")]
    [InlineData("rsa key")]
    [InlineData("other curve")]
    [InlineData("http")]
    [InlineData("path")]
    [InlineData("not json")]
    [InlineData("not a service account")]
    [InlineData("project")]
    [InlineData("google key")]
    public async Task The_options_are_checked_at_start_without_quoting_a_key(
        string mistake
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        using var rsa = RSA.Create(2048);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        await using ServiceProvider services = host.Build(
            (h, options) =>
            {
                ApplePushOptions apple = options.Apps["main"].Apple!;
                GooglePushOptions google = options.Apps["main"].Google!;
                switch (mistake)
                {
                    case "no apps":
                        options.Apps.Clear();
                        break;
                    case "empty app":
                        options.Apps["main"] = new();
                        break;
                    case "team":
                        apple.TeamId = "short";
                        break;
                    case "bundle":
                        apple.BundleId = "com/example";
                        break;
                    case "no key":
                        apple.Production = null;
                        apple.Development = null;
                        break;
                    case "key id":
                        apple.Production!.KeyId =
                            h.AppleKey.ExportPkcs8PrivateKeyPem();
                        break;
                    case "public key":
                        apple.Production!.PrivateKeyPem =
                            h.AppleKey.ExportSubjectPublicKeyInfoPem();
                        break;
                    case "rsa key":
                        apple.Development!.PrivateKeyPem =
                            rsa.ExportPkcs8PrivateKeyPem();
                        break;
                    case "other curve":
                        apple.Production!.PrivateKeyPem =
                            other.ExportPkcs8PrivateKeyPem();
                        break;
                    case "http":
                        apple.Production!.Address = new("http://127.0.0.1");
                        break;
                    case "path":
                        google.Address = new("https://127.0.0.1/fcm");
                        break;
                    case "not json":
                        google.ServiceAccountJson =
                            h.GoogleKey.ExportPkcs8PrivateKeyPem();
                        break;
                    case "not a service account":
                        google.ServiceAccountJson = h.ServiceAccount()
                            .Replace(
                                "service_account",
                                "authorized_user",
                                StringComparison.Ordinal
                            );
                        break;
                    case "project":
                        google.ServiceAccountJson = h.ServiceAccount()
                            .Replace(
                                "example-project",
                                "../elsewhere",
                                StringComparison.Ordinal
                            );
                        break;
                    case "google key":
                        google.ServiceAccountJson = h.ServiceAccount()
                            .Replace(
                                "PRIVATE KEY",
                                "BROKEN KEY",
                                StringComparison.Ordinal
                            );
                        break;
                }
            }
        );

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                services.GetRequiredService<IStartupValidator>().Validate()
            );

        Assert.DoesNotContain(
            "KEY-----",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task Correct_options_pass_the_check_at_start()
    {
        await using PushHost host = await PushHost.StartAsync();
        await using ServiceProvider services = host.Build();

        services.GetRequiredService<IStartupValidator>().Validate();
    }

    private static PushRequest Longer(PushRequest request, TimeSpan left) =>
        new()
        {
            App = request.App,
            Platform = request.Platform,
            Payload = request.Payload,
            ExpiresAt = request.ExpiresAt - TimeSpan.FromSeconds(60) + left,
            Target = request.Target,
        };

    private static PushRequest Budget(PushRequest request, TimeSpan budget) =>
        new()
        {
            App = request.App,
            Platform = request.Platform,
            Payload = request.Payload,
            ExpiresAt = request.ExpiresAt,
            Budget = budget,
            Target = request.Target,
        };
}
