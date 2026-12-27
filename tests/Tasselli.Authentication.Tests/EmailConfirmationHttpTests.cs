using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// MapTasselliEmailConfirmation over the real stores, on both profiles.
public sealed class EmailConfirmationHttpTests
{
    private const string Address = "ada@example.com";

    private static readonly ImmutableArray<byte> CodeKey =
    [
        .. Enumerable.Range(200, 32).Select(value => (byte)value),
    ];

    public static TheoryData<SessionProfile, OneTimeCodeFormat> Formats =>
        new()
        {
            { SessionProfile.Browser, OneTimeCodeFormat.Numeric },
            { SessionProfile.Native, OneTimeCodeFormat.Numeric },
            { SessionProfile.Browser, OneTimeCodeFormat.Alphanumeric },
            { SessionProfile.Native, OneTimeCodeFormat.Alphanumeric },
        };

    public static TheoryData<SessionProfile> Profiles =>
        [SessionProfile.Browser, SessionProfile.Native];

    [Theory]
    [MemberData(nameof(Formats))]
    public async Task ACodeConfirmsTheSessionSubjectsPendingAddressOnce(
        SessionProfile profile,
        OneTimeCodeFormat format
    )
    {
        await using Confirmation c = await Confirmation.StartAsync(options =>
            options.CodeFormat = format
        );
        LoginClient client = await c.SignInAsync(profile);

        using HttpResponseMessage requested = await client.PostAsync(
            Confirmation.Path("/request"),
            new { }
        );

        Assert.Equal(HttpStatusCode.Accepted, requested.StatusCode);
        JsonElement value = await LoginHost.ValueAsync(requested);
        Assert.Equal("code", value.GetProperty("mode").GetString());
        Assert.Equal(
            format == OneTimeCodeFormat.Numeric ? "numeric" : "alphanumeric",
            value.GetProperty("codeFormat").GetString()
        );
        string challenge = value.GetProperty("challengeId").GetString()!;
        Assert.Equal(66, challenge.Length);
        Assert.True(value.TryGetProperty("expiresAt", out _));
        EmailConfirmationMessage mail = Assert.Single(c.Mailer.Sent);
        Assert.Equal(Address, mail.Address);

        // Typed with a hyphen in place of the space.
        string typed = mail.DisplayCode![..3] + "-" + mail.DisplayCode[4..];
        JsonElement confirmed = await LoginHost.ValueAsync(
            await client.PostAsync(
                Confirmation.Path("/code"),
                new { challengeId = challenge, code = " " + typed + " " }
            )
        );
        Assert.True(confirmed.GetProperty("confirmed").GetBoolean());
        Assert.Equal(Address, confirmed.GetProperty("address").GetString());
        Assert.Equal(
            [(c.Host.F.Subject, Address)],
            c.Target.Confirmed.ToArray()
        );

        JsonElement replay = await LoginHost.ErrorAsync(
            await client.PostAsync(
                Confirmation.Path("/code"),
                new { challengeId = challenge, code = mail.Code }
            ),
            HttpStatusCode.Conflict
        );
        Assert.Equal(
            "Authentication.EmailConfirmationUsed",
            replay.GetProperty("code").GetString()
        );
        Assert.Single(c.Target.Confirmed);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task WrongCodesAnswerWrongCodeThenTheChallengeBurns(
        SessionProfile profile
    )
    {
        await using Confirmation c = await Confirmation.StartAsync();
        LoginClient client = await c.SignInAsync(profile);
        string challenge = await c.RequestAsync(client);
        string code = c.Mailer.Sent[0].Code!;
        string wrong = code == "000000" ? "000001" : "000000";

        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(
                "Authentication.EmailConfirmationWrongCode",
                await c.FailAsync(
                    client,
                    "/code",
                    new { challengeId = challenge, code = wrong },
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(
            "Authentication.EmailConfirmationExhausted",
            await c.FailAsync(
                client,
                "/code",
                new { challengeId = challenge, code },
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await c.FailAsync(
                client,
                "/code",
                new { challengeId = challenge, code },
                HttpStatusCode.BadRequest
            )
        );
        Assert.Empty(c.Target.Confirmed);
    }

    [Fact]
    public async Task AnExpiredCodeAnswersExpired()
    {
        await using Confirmation c = await Confirmation.StartAsync(options =>
            options.CodeLifetime = TimeSpan.FromMinutes(2)
        );
        LoginClient client = await c.SignInAsync(SessionProfile.Browser);
        string challenge = await c.RequestAsync(client);
        c.Host.F.Clock.Advance(TimeSpan.FromMinutes(2));

        Assert.Equal(
            "Authentication.EmailConfirmationExpired",
            await c.FailAsync(
                client,
                "/code",
                new { challengeId = challenge, code = c.Mailer.Sent[0].Code },
                HttpStatusCode.BadRequest
            )
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AResendInvalidatesThePreviousChallenge(
        SessionProfile profile
    )
    {
        await using Confirmation c = await Confirmation.StartAsync();
        LoginClient client = await c.SignInAsync(profile);
        string first = await c.RequestAsync(client);
        string second = await c.RequestAsync(client);

        Assert.NotEqual(first, second);
        Assert.Equal(
            "Authentication.InvalidProof",
            await c.FailAsync(
                client,
                "/code",
                new { challengeId = first, code = c.Mailer.Sent[0].Code },
                HttpStatusCode.BadRequest
            )
        );
        Assert.True(
            (
                await LoginHost.ValueAsync(
                    await client.PostAsync(
                        Confirmation.Path("/code"),
                        new
                        {
                            challengeId = second,
                            code = c.Mailer.Sent[1].Code,
                        }
                    )
                )
            )
                .GetProperty("confirmed")
                .GetBoolean()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnotherSubjectsOrAMalformedChallengeAnswersInvalidProof(
        SessionProfile profile
    )
    {
        await using Confirmation c = await Confirmation.StartAsync();
        LoginClient owner = await c.SignInAsync(profile);
        string challenge = await c.RequestAsync(owner);
        string code = c.Mailer.Sent[0].Code!;
        AuthenticationSubject other = new("cloud", TestUserIds.Of("user-2"));
        LoginClient stranger = await c.SignInAsync(
            profile,
            other,
            "bob@example.com"
        );

        foreach (
            object body in new object[]
            {
                new { challengeId = challenge, code },
                new
                {
                    challengeId = challenge[..21] + "B" + challenge[22..],
                    code,
                },
                new { challengeId = challenge[..65] + "B", code },
                new { challengeId = "not-a-challenge", code },
                new { challengeId = (string?)null, code },
                new { challengeId = challenge, code = "12345" },
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidProof",
                await c.FailAsync(
                    stranger,
                    "/code",
                    body,
                    HttpStatusCode.BadRequest
                )
            );
        }
        // None of them spent an attempt of the owner's challenge.
        Assert.True(
            (
                await LoginHost.ValueAsync(
                    await owner.PostAsync(
                        Confirmation.Path("/code"),
                        new { challengeId = challenge, code }
                    )
                )
            )
                .GetProperty("confirmed")
                .GetBoolean()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ASubjectWithoutAPendingAddressGetsTheSameAnswer(
        SessionProfile profile
    )
    {
        await using Confirmation c = await Confirmation.StartAsync(options =>
            options.MinimumDuration = TimeSpan.FromMilliseconds(300)
        );
        LoginClient client = await c.SignInAsync(profile);
        // The first request pays the warm-up of the host.
        await c.RequestAsync(client);
        c.Mailer.Sent.Clear();

        var shapes = new List<string>();
        var durations = new List<double>();
        foreach (string? address in new[] { Address, null, "bad\u0001address" })
        {
            c.Target.Pending[c.Host.F.Subject] = address;
            long started = Stopwatch.GetTimestamp();
            using HttpResponseMessage response = await client.PostAsync(
                Confirmation.Path("/request"),
                new { }
            );
            durations.Add(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            JsonElement value = await LoginHost.ValueAsync(response);
            Assert.Equal(
                66,
                value.GetProperty("challengeId").GetString()!.Length
            );
            shapes.Add(
                string.Join(
                    ",",
                    value.EnumerateObject().Select(property => property.Name)
                )
                    + ":"
                    + value.GetProperty("mode").GetString()
                    + ":"
                    + value.GetProperty("codeFormat").GetString()
            );
        }

        Assert.Single(c.Mailer.Sent);
        Assert.All(shapes, shape => Assert.Equal(shapes[0], shape));
        Assert.All(durations, duration => Assert.True(duration >= 250));
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task LinkModeConfirmsByAnExplicitPostForTheSessionSubjectOnly(
        SessionProfile profile
    )
    {
        await using Confirmation c = await Confirmation.StartAsync(options =>
        {
            options.Mode = EmailConfirmationMode.Link;
            options.CodeKey = [];
        });
        LoginClient owner = await c.SignInAsync(profile);
        LoginClient stranger = await c.SignInAsync(
            profile,
            new("cloud", TestUserIds.Of("user-2")),
            "bob@example.com"
        );

        JsonElement value = await LoginHost.ValueAsync(
            await owner.PostAsync(Confirmation.Path("/request"), new { })
        );
        Assert.Equal("link", value.GetProperty("mode").GetString());
        Assert.Equal(
            JsonValueKind.Null,
            value.GetProperty("challengeId").ValueKind
        );
        Assert.Equal(
            JsonValueKind.Null,
            value.GetProperty("codeFormat").ValueKind
        );
        string token = c.Mailer.Sent[0].Token!;

        // Tasselli maps no GET: following the mail link spends nothing.
        using (
            HttpResponseMessage get = await owner.SendAsync(
                Confirmation.Path("/link?token=" + token)
            )
        )
        {
            Assert.False(get.IsSuccessStatusCode);
        }
        Assert.Equal(
            "Authentication.InvalidProof",
            await c.FailAsync(
                stranger,
                "/link",
                new { token },
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await c.FailAsync(
                owner,
                "/link",
                new { token = token[..65] + "B" },
                HttpStatusCode.BadRequest
            )
        );
        JsonElement confirmed = await LoginHost.ValueAsync(
            await owner.PostAsync(Confirmation.Path("/link"), new { token })
        );
        Assert.Equal(Address, confirmed.GetProperty("address").GetString());
        Assert.Equal(
            "Authentication.EmailConfirmationUsed",
            await c.FailAsync(
                owner,
                "/link",
                new { token },
                HttpStatusCode.Conflict
            )
        );
        // A spent link of another account tells no more than an active one.
        Assert.Equal(
            "Authentication.InvalidProof",
            await c.FailAsync(
                stranger,
                "/link",
                new { token },
                HttpStatusCode.BadRequest
            )
        );
        // A code challenge is no link and the other way around.
        Assert.Equal(
            "Authentication.InvalidProof",
            await c.FailAsync(
                owner,
                "/code",
                new { challengeId = token, code = "123456" },
                HttpStatusCode.BadRequest
            )
        );
    }

    // The target names a new address: the mail carries the reason, and the
    // target gets it back from the confirmation. The wire does not change.
    [Theory]
    [InlineData(EmailConfirmationMode.Code)]
    [InlineData(EmailConfirmationMode.Link)]
    public async Task ATargetThatSupportsANewAddressConfirmsBothReasons(
        EmailConfirmationMode mode
    )
    {
        var target = new ChangeTarget();
        await using Confirmation c = await Confirmation.StartAsync(
            options => options.Mode = mode,
            target: target
        );
        LoginClient client = await c.SignInAsync(SessionProfile.Browser);

        foreach (
            EmailConfirmationReason reason in new[]
            {
                EmailConfirmationReason.CurrentAddress,
                EmailConfirmationReason.NewAddress,
            }
        )
        {
            target.Reason = reason;
            JsonElement requested = await LoginHost.ValueAsync(
                await client.PostAsync(Confirmation.Path("/request"), new { })
            );
            EmailConfirmationMessage mail = c.Mailer.Sent[^1];
            Assert.Equal(reason, mail.Reason);

            JsonElement confirmed = await LoginHost.ValueAsync(
                mode == EmailConfirmationMode.Code
                    ? await client.PostAsync(
                        Confirmation.Path("/code"),
                        new
                        {
                            challengeId = requested
                                .GetProperty("challengeId")
                                .GetString(),
                            code = mail.Code,
                        }
                    )
                    : await client.PostAsync(
                        Confirmation.Path("/link"),
                        new { token = mail.Token }
                    )
            );

            Assert.Equal(
                ["confirmed", "address"],
                confirmed.EnumerateObject().Select(property => property.Name)
            );
        }
        Assert.Equal(
            [
                (Address, EmailConfirmationReason.CurrentAddress),
                (Address, EmailConfirmationReason.NewAddress),
            ],
            target.Reasons.ToArray()
        );
        Assert.Empty(target.Confirmed);
    }

    // The host asked for the new address through the service; its target does
    // not know the reason.
    [Theory]
    [InlineData(EmailConfirmationMode.Code)]
    [InlineData(EmailConfirmationMode.Link)]
    public async Task ATargetWithoutSupportLeavesANewAddressUnspent(
        EmailConfirmationMode mode
    )
    {
        await using Confirmation c = await Confirmation.StartAsync(options =>
            options.Mode = mode
        );
        LoginClient client = await c.SignInAsync(SessionProfile.Browser);
        await using AsyncServiceScope scope =
            c.Host.App.Services.CreateAsyncScope();
        EmailConfirmationService service =
            scope.ServiceProvider.GetRequiredService<EmailConfirmationService>();
        AuthenticationSubject subject = c.Host.F.Subject;
        EmailConfirmationChallenge challenge = await service.RequestAsync(
            subject,
            "new@example.com",
            EmailConfirmationReason.NewAddress
        );
        EmailConfirmationMessage mail = Assert.Single(c.Mailer.Sent);
        bool code = mode == EmailConfirmationMode.Code;

        Assert.Equal(
            "Authentication.InvalidProof",
            await c.FailAsync(
                client,
                code ? "/code" : "/link",
                code
                    ? new
                    {
                        challengeId = challenge.ChallengeId,
                        code = mail.Code,
                    }
                    : new { token = mail.Token },
                HttpStatusCode.BadRequest
            )
        );

        Assert.Empty(c.Target.Confirmed);
        EmailConfirmationResult confirmed = code
            ? await service.ConfirmCodeAsync(
                subject,
                challenge.ChallengeId!,
                mail.Code!,
                EmailConfirmationReason.NewAddress
            )
            : await service.ConfirmLinkAsync(
                mail.Token!,
                subject,
                EmailConfirmationReason.NewAddress
            );
        Assert.Equal(EmailConfirmationStatus.Confirmed, confirmed.Status);
    }

    [Fact]
    public async Task ANewAddressFromATargetWithoutSupportThrowsAndMailsNothing()
    {
        var target = new ChangeTarget
        {
            Supported = false,
            Reason = EmailConfirmationReason.NewAddress,
        };
        await using Confirmation c = await Confirmation.StartAsync(
            target: target
        );
        LoginClient client = await c.SignInAsync(SessionProfile.Browser);

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                client.PostAsync(Confirmation.Path("/request"), new { })
            );

        Assert.Contains("SupportsNewAddress", error.Message);
        Assert.Empty(c.Mailer.Sent);
    }

    [Fact]
    public async Task ATargetWithoutTheNewMembersKnowsOnlyTheCurrentAddress()
    {
        var target = new Target();
        IEmailConfirmationTarget port = target;
        AuthenticationSubject subject = new("cloud", TestUserIds.Of("user-1"));

        Assert.False(port.SupportsNewAddress);
        Assert.Null(await port.PendingAsync(subject, default));
        target.Pending[subject] = Address;
        Assert.Equal(
            new(Address, EmailConfirmationReason.CurrentAddress),
            await port.PendingAsync(subject, default)
        );
        await port.ConfirmedAsync(
            subject,
            Address,
            EmailConfirmationReason.CurrentAddress,
            default
        );
        await Assert.ThrowsAsync<NotSupportedException>(() =>
            port.ConfirmedAsync(
                subject,
                Address,
                EmailConfirmationReason.NewAddress,
                default
            )
        );
        Assert.Equal([(subject, Address)], target.Confirmed.ToArray());
    }

    [Fact]
    public async Task TheRoutesNeedASession()
    {
        await using Confirmation c = await Confirmation.StartAsync();
        LoginClient anonymous = await c.Host.ClientAsync(
            SessionProfile.Browser
        );

        foreach (string route in new[] { "/request", "/code", "/link" })
        {
            using HttpResponseMessage response = await anonymous.PostAsync(
                Confirmation.Path(route),
                new { }
            );
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }
        Assert.Empty(c.Mailer.Sent);
    }

    [Fact]
    public async Task ABrowserRequestWithoutItsOwnCsrfTokenIsRefused()
    {
        await using Confirmation c = await Confirmation.StartAsync();
        LoginClient client = await c.SignInAsync(SessionProfile.Browser);
        LoginClient other = await c.Host.ClientAsync(SessionProfile.Browser);
        (Dictionary<string, string> cookies, string own) = client.Save();
        string challenge = c.Host.F.Subject.UserId.ToString("N");

        foreach (
            (string route, object body) in new (string, object)[]
            {
                ("/request", new { }),
                ("/code", new { challengeId = challenge, code = "123456" }),
                ("/link", new { token = challenge }),
            }
        )
        {
            // The session handler refuses a browser write whose token is
            // missing or another client's, as on every identity route: 401
            // Authentication.InvalidSession, never reaching the route.
            foreach (string csrf in new[] { other.Csrf, "" })
            {
                client.Restore((cookies, csrf));
                using HttpResponseMessage refused = await client.PostAsync(
                    Confirmation.Path(route),
                    body
                );
                Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
                Assert.Contains(
                    "Authentication.InvalidSession",
                    await refused.Content.ReadAsStringAsync(),
                    StringComparison.Ordinal
                );
            }
        }
        Assert.Empty(c.Mailer.Sent);
        Assert.Empty(c.Target.Confirmed);
        // The session's own token still works.
        client.Restore((cookies, own));
        Assert.Equal(66, (await c.RequestAsync(client)).Length);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ARestrictedSessionIsRefused(SessionProfile profile)
    {
        // The seeded password is shorter than the policy, so the login
        // starts a PasswordChangeRequired session.
        await using Confirmation c = await Confirmation.StartAsync(
            identity: options =>
            {
                options.Password.MinimumLength = 30;
                options.Password.Enforcement =
                    PasswordPolicyEnforcement.RequireChangeAtLogin;
            }
        );
        LoginClient client = await c.SignInAsync(profile);

        foreach (string route in new[] { "/request", "/code", "/link" })
        {
            using HttpResponseMessage response = await client.PostAsync(
                Confirmation.Path(route),
                new
                {
                    challengeId = "x",
                    code = "123456",
                    token = "x",
                }
            );
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Contains(
                "Authentication.SessionRestricted",
                await response.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
        Assert.Empty(c.Mailer.Sent);
    }

    [Fact]
    public async Task CodeModeWithoutACodeKeyFailsAtStart()
    {
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(async () =>
            {
                await using Confirmation c = await Confirmation.StartAsync(
                    options => options.CodeKey = []
                );
            });
        Assert.Contains("CodeKey", error.Message);
    }

    [Fact]
    public async Task MappingNeedsTheServiceAndTheTarget()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Services.AddTasselliIdentity(_ => { }, passwords: false);
        await using WebApplication app = builder.Build();

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                app.MapTasselliEmailConfirmation()
            );
        Assert.Contains("IEmailConfirmationTarget", error.Message);
    }

    private sealed class Confirmation : IAsyncDisposable
    {
        public LoginHost Host { get; private set; } = null!;

        public ConfirmationMailer Mailer { get; }
        public Target Target { get; }

        private Confirmation(ConfirmationMailer mailer, Target target)
        {
            Mailer = mailer;
            Target = target;
        }

        public static string Path(string route) =>
            "/auth/identity/email-confirmation" + route;

        public static async Task<Confirmation> StartAsync(
            Action<TasselliEmailConfirmationOptions>? configure = null,
            Action<TasselliIdentityOptions>? identity = null,
            Target? target = null
        )
        {
            var mailer = new ConfirmationMailer();
            target ??= new Target();
            var confirmation = new Confirmation(mailer, target);
            await confirmation.HostAsync(
                services: services =>
                {
                    services.AddSingleton<IEmailConfirmationMailer>(mailer);
                    services.AddSingleton<IEmailConfirmationTarget>(target);
                    services.AddTasselliEmailConfirmation(options =>
                    {
                        options.Mode = EmailConfirmationMode.Code;
                        options.CodeKey = CodeKey;
                        options.MinimumDuration = TimeSpan.Zero;
                        configure?.Invoke(options);
                    });
                },
                map: app => app.MapTasselliEmailConfirmation(),
                identity: identity
            );
            return confirmation;
        }

        public async Task<LoginClient> SignInAsync(
            SessionProfile profile,
            AuthenticationSubject? subject = null,
            string login = LoginHostDefaults.Login
        )
        {
            subject ??= Host.F.Subject;
            await Host.SeedAsync(subject);
            Host.Resolver.Add(login, subject);
            Target.Pending.TryAdd(
                subject,
                subject == Host.F.Subject ? Address : login
            );
            LoginClient client = await Host.ClientAsync(profile);
            client.Remember(
                await LoginHost.ValueAsync(await client.LoginAsync(login))
            );
            return client;
        }

        public async Task<string> RequestAsync(LoginClient client) =>
            (
                await LoginHost.ValueAsync(
                    await client.PostAsync(Path("/request"), new { })
                )
            )
                .GetProperty("challengeId")
                .GetString()!;

        public async Task<string?> FailAsync(
            LoginClient client,
            string route,
            object body,
            HttpStatusCode status
        ) =>
            (
                await LoginHost.ErrorAsync(
                    await client.PostAsync(Path(route), body),
                    status
                )
            )
                .GetProperty("code")
                .GetString();

        public ValueTask DisposeAsync() => Host.DisposeAsync();

        private async Task HostAsync(
            Action<IServiceCollection> services,
            Action<WebApplication> map,
            Action<TasselliIdentityOptions>? identity
        ) =>
            Host = await LoginHost.StartAsync(
                identity: identity,
                services: services,
                map: map
            );
    }

    private sealed class ConfirmationMailer : IEmailConfirmationMailer
    {
        public List<EmailConfirmationMessage> Sent { get; } = [];

        public Task SendAsync(
            EmailConfirmationMessage message,
            CancellationToken cancellationToken
        )
        {
            lock (Sent)
            {
                Sent.Add(message);
            }
            return Task.CompletedTask;
        }
    }

    // Knows the reasons: names the pending address with the one set here.
    private sealed class ChangeTarget : Target, IEmailConfirmationTarget
    {
        public bool Supported { get; init; } = true;
        public EmailConfirmationReason Reason { get; set; }

        public ConcurrentQueue<(
            string,
            EmailConfirmationReason
        )> Reasons { get; } = new();

        public bool SupportsNewAddress => Supported;

        public async Task<PendingEmailAddress?> PendingAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            await PendingAddressAsync(subject, cancellationToken) is { } address
                ? new(address, Reason)
                : null;

        public Task ConfirmedAsync(
            AuthenticationSubject subject,
            string address,
            EmailConfirmationReason reason,
            CancellationToken cancellationToken
        )
        {
            Reasons.Enqueue((address, reason));
            return Task.CompletedTask;
        }
    }

    private class Target : IEmailConfirmationTarget
    {
        public ConcurrentDictionary<
            AuthenticationSubject,
            string?
        > Pending { get; } = new();

        public ConcurrentQueue<(
            AuthenticationSubject,
            string
        )> Confirmed { get; } = new();

        public Task<string?> PendingAddressAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                Pending.TryGetValue(subject, out string? address)
                    ? address
                    : null
            );

        public Task ConfirmedAsync(
            AuthenticationSubject subject,
            string address,
            CancellationToken cancellationToken
        )
        {
            Confirmed.Enqueue((subject, address));
            return Task.CompletedTask;
        }
    }
}
