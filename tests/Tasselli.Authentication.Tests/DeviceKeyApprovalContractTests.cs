using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The contracts of the device key approval (RFC 0011): the signed message,
// the options, the link and the start checks.
public sealed class DeviceKeyApprovalContractTests
{
    // The fixed vector: a purpose:action message of 434 bytes, built and
    // signed with openssl, so it is verified here and never produced.
    private const string VectorBinding =
        "3q2-7wAAAAEaB4kS9zLmQ0Vd1cXyRk5pT0hY2Ew6uJg";
    private const string VectorRequesterBinding =
        "Yh9kQ2vN4rT7wX1zB5mD8pF3sH6jL0cV-aE_gKuPiOo";
    private const string VectorApproval =
        "QXBwcm92YWwtaWQtZXhhbXBsZS0wMTIzNDU2Nzg5MDE";
    private const string VectorConfirmation = "q3J0Q2xkYm9yZ2l4aWV6Yw";
    private const string VectorKeyId =
        "oEEluOaqHXRwsfCzCCrzKt-02RLGO2WustXT1Wx1oRM";
    private const string VectorPublicKey =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWEcBeRZYxQJBeS7Ur9-jkLMTBXy0IBMoMUsNC-Yhg-q_1HIFNK7WhqU1KnDbKzOT9q2UctWzvaxpyzCmh5tuCw";
    private const string VectorSignature =
        "MEYCIQCZMxPEmLLfivTyLOehpmqQlQTJ-C-SvxwCwpc4Rzvh9AIhAJQm0oLEivK1T75In4MUazbIp2bllA2zUEQpdKvfYI1a";
    private const string VectorText =
        "tasselli-device-key-approval/1\n"
        + "purpose:action\n"
        + "client:ios\n"
        + "key:oEEluOaqHXRwsfCzCCrzKt-02RLGO2WustXT1Wx1oRM\n"
        + "binding:fad93029fa073c363a538979d4562e90edf3560d061f217ec21572f93897700d\n"
        + "approval:QXBwcm92YWwtaWQtZXhhbXBsZS0wMTIzNDU2Nzg5MDE\n"
        + "expires:2026-12-22T10:06:00Z\n"
        + "requester:02b2fa5e80efc96ae5714db987e04b15be93051f292a2d4580dddd1dbcb1ce81\n"
        + "origin:https://app.example.com\n"
        + "number:47\n"
        + "action:project.delete\n"
        + "confirmation:q3J0Q2xkYm9yZ2l4aWV6Yw\n";

    private const StrongAuthenticationMethods Both =
        StrongAuthenticationMethods.Totp
        | StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;

    private static readonly DateTimeOffset VectorExpiry = new(
        2026,
        12,
        22,
        10,
        6,
        0,
        TimeSpan.Zero
    );

    [Fact]
    public void TheMessageWriterReproducesTheFixedVector()
    {
        byte[] message = Vector();

        Assert.Equal(Encoding.ASCII.GetBytes(VectorText), message);
        Assert.Equal(434, message.Length);
        Assert.Equal(
            "11ea59c33c14be5fa47ed727a01053a158aea671f0d54442f66358667a62bbd1",
            Convert.ToHexStringLower(SHA256.HashData(message))
        );
    }

    [Fact]
    public void TheFixedVectorSignatureVerifies()
    {
        Assert.True(
            DeviceKeyEncoding.TryParsePublicKey(
                VectorPublicKey,
                out byte[] spki
            )
        );
        Assert.Equal(VectorKeyId, DeviceKeyEncoding.KeyId(spki));
        Assert.True(
            DeviceKeyEncoding.TryParseSignature(VectorSignature, out byte[] der)
        );

        Assert.True(DeviceKeyEncoding.Verify(spki, Vector(), der));
        Assert.False(DeviceKeyEncoding.Verify(spki, Vector(number: "48"), der));
    }

    [Theory]
    [InlineData(0, "purpose:sign-in")]
    [InlineData(1, "purpose:step-up")]
    [InlineData(3, "purpose:account-change")]
    public void EveryOtherPurposeHasTwelveLinesAndNoAction(
        int purpose,
        string line
    )
    {
        string text = Encoding.ASCII.GetString(
            Vector((DeviceKeyApprovalPurpose)purpose, null, null)
        );

        string[] lines = text[..^1].Split('\n');
        Assert.Equal(12, lines.Length);
        Assert.Equal(line, lines[1]);
        Assert.Equal("action:-", lines[10]);
        Assert.Equal("confirmation:-", lines[11]);
    }

    [Fact]
    public void TheWriterRefusesValuesThatDoNotFitTheirLine()
    {
        const DeviceKeyApprovalPurpose stepUp = DeviceKeyApprovalPurpose.StepUp;
        Action[] refused =
        [
            () => Vector(client: "io\ns"),
            () => Vector(keyId: "short"),
            () => Vector(binding: ""),
            () => Vector(approval: VectorApproval + "A"),
            () => Vector(requester: new string('A', 64)),
            () => Vector(requester: new string('a', 63)),
            () => Vector(origin: "http://app.example.com"),
            () => Vector(origin: "https://app.example.com/"),
            () => Vector(origin: "https://app.example.com\nnumber:10"),
            () => Vector(origin: "https://caf\u00e9.example.com"),
            () => Vector(number: "7"),
            () => Vector(number: "4\n"),
            () => Vector(number: "\u0664\u0667"),
            () => Vector(action: "Project.Delete"),
            () => Vector(action: null),
            () => Vector(confirmation: null),
            () => Vector(confirmation: "short"),
            () => Vector(stepUp, "project.delete", null),
            () => Vector(stepUp, null, VectorConfirmation),
        ];

        Assert.All(refused, write => Assert.Throws<ArgumentException>(write));
    }

    [Theory]
    [InlineData("https://app.example.com/approve", true)]
    [InlineData("https://app.example.com", true)]
    [InlineData("https://app.example.com/@team/approve", true)]
    [InlineData("", false)]
    [InlineData("/approve", false)]
    [InlineData("http://app.example.com/approve", false)]
    [InlineData("https://", false)]
    [InlineData("https://user@app.example.com/approve", false)]
    [InlineData("https://@app.example.com/approve", false)]
    [InlineData("https://app.example.com/approve?", false)]
    [InlineData("https://app.example.com/approve?x=1", false)]
    [InlineData("https://app.example.com/approve#", false)]
    [InlineData(" https://app.example.com/approve", false)]
    [InlineData("https://app.example.com/appr ove", false)]
    public void TheLinkIsAPlainHttpsUrl(string link, bool valid)
    {
        DeviceKeyApprovalOptions options = Valid();
        options.Link = link;

        Assert.Equal(valid, options.IsValid());
    }

    [Fact]
    public void TheApprovalIdGoesInTheFragmentOfTheLink() =>
        Assert.Equal(
            "https://app.example.com/approve#" + VectorApproval,
            Valid().LinkTo(VectorApproval)
        );

    [Fact]
    public void TheOptionsHoldTheirRanges()
    {
        DeviceKeyApprovalOptions defaults = Valid();
        Assert.True(defaults.IsValid());
        Assert.Equal(TimeSpan.FromMinutes(2), defaults.Lifetime);
        Assert.Equal(3, defaults.MaximumNumberAttempts);
        Assert.Equal(2, defaults.RetryAfterSeconds);
        Assert.Equal(new(TimeSpan.FromHours(1), 20), defaults.BeginLimit);
        Assert.Equal(TimeSpan.FromSeconds(1), defaults.LocationTimeout);

        Action<DeviceKeyApprovalOptions>[] accepted =
        [
            options => options.Lifetime = TimeSpan.FromMinutes(1),
            options => options.Lifetime = TimeSpan.FromMinutes(5),
            options => options.MaximumNumberAttempts = 1,
            options => options.MaximumNumberAttempts = 5,
            options => options.RetryAfterSeconds = 1,
            options => options.RetryAfterSeconds = 10,
            options => options.LocationTimeout = TimeSpan.FromMilliseconds(100),
            options => options.LocationTimeout = TimeSpan.FromSeconds(3),
        ];
        Action<DeviceKeyApprovalOptions>[] refused =
        [
            options => options.Lifetime = TimeSpan.FromSeconds(59),
            options => options.Lifetime = TimeSpan.FromSeconds(301),
            options => options.MaximumNumberAttempts = 0,
            options => options.MaximumNumberAttempts = 6,
            options => options.RetryAfterSeconds = 0,
            options => options.RetryAfterSeconds = 11,
            options => options.LocationTimeout = TimeSpan.FromMilliseconds(99),
            options => options.LocationTimeout = TimeSpan.FromSeconds(3.1),
            options => options.BeginLimit = new(TimeSpan.FromHours(1), 0),
            options => options.Origin = "http://app.example.com",
        ];
        Assert.All(accepted, change => Assert.True(Changed(change)));
        Assert.All(refused, change => Assert.False(Changed(change)));

        static bool Changed(Action<DeviceKeyApprovalOptions> change)
        {
            DeviceKeyApprovalOptions options = Valid();
            change(options);
            return options.IsValid();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void StartAcceptsTheRegistrationInEitherOrder(bool approvalsFirst)
    {
        using ServiceProvider provider = Services(
                approvalsFirst: approvalsFirst
            )
            .BuildServiceProvider();

        provider.GetRequiredService<IStartupValidator>().Validate();

        Assert.Equal(
            "https://app.example.com",
            provider
                .GetRequiredService<IOptions<DeviceKeyApprovalOptions>>()
                .Value.Origin
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EveryServiceWithDeviceKeysHasTheApprovalsInEitherOrder(
        bool approvalsFirst
    )
    {
        ServiceCollection services = Services(approvalsFirst: approvalsFirst);
        services.AddSingleton<ILoginContinuationStore, ApprovalContinuations>();
        using ServiceProvider provider = services.BuildServiceProvider();

        DeviceKeyApprovalSupport approvals = DeviceKeySupport
            .From(provider)!
            .Approvals!;

        Assert.Equal("https://app.example.com", approvals.Options.Origin);
        Assert.IsType<ApprovalContinuations>(approvals.Continuations);
        // No resolver is registered.
        Assert.Null(approvals.Locate);
        using ServiceProvider without = Services(
                methods: StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.DeviceKey,
                approvals: false
            )
            .BuildServiceProvider();
        Assert.Null(DeviceKeySupport.From(without)!.Approvals);
    }

    [Fact]
    public void StartRefusesTheMethodWithoutTheRegistrationAndTheReverse()
    {
        Refused(Services(approvals: false), "AddTasselliDeviceKeyApprovals");
        Refused(
            Services(
                methods: StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.DeviceKey
            ),
            "StrongAuthenticationMethods.DeviceKeyApproval"
        );
    }

    [Fact]
    public void StartRefusesApprovalsWithoutDeviceKeys() =>
        Refused(
            Services(
                methods: StrongAuthenticationMethods.DeviceKeyApproval,
                deviceKeys: false
            ),
            "needs AddTasselliDeviceKeys"
        );

    [Fact]
    public void StartRefusesApprovalsWithoutFreshFactor()
    {
        ServiceCollection services = Services();
        services.Configure<TasselliIdentityOptions>(options =>
            options.AccountChange.Mode = AccountChangeMode.Session
        );

        Refused(services, "FreshFactor");
    }

    [Fact]
    public void StartRefusesAnOriginTheHostDoesNotServe()
    {
        ServiceCollection other = Services();
        other.Configure<DeviceKeyApprovalOptions>(options =>
            options.Origin = "https://other.example.com"
        );
        Refused(other, "BrowserOrigins");

        ServiceCollection none = Services();
        none.Configure<SessionHttpOptions>(options =>
            options.BrowserOrigins = []
        );
        Refused(none, "BrowserOrigins");

        ServiceCollection second = Services();
        second.Configure<SessionHttpOptions>(options =>
            options.BrowserOrigins = [
                "https://app.example.com",
                "https://other.example.com",
            ]
        );
        second.Configure<DeviceKeyApprovalOptions>(options =>
            options.Origin = "https://other.example.com"
        );
        using ServiceProvider provider = second.BuildServiceProvider();
        provider.GetRequiredService<IStartupValidator>().Validate();
    }

    [Fact]
    public void StartRefusesAnInvalidLink()
    {
        ServiceCollection services = Services();
        services.Configure<DeviceKeyApprovalOptions>(options =>
            options.Link = "https://app.example.com/approve?x=1"
        );

        Refused(services, "Invalid device key approval configuration");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheIdentityOptionsNameTheMethodOnlyWhenItIsOn(bool stepUp)
    {
        static void Configure(ServiceCollection services, bool stepUp) =>
            services.AddTasselliIdentityPolicy(options =>
            {
                options.AccountChange.Mode = AccountChangeMode.FreshFactor;
                options.StepUpMethods |=
                    StrongAuthenticationMethods.DeviceKeyApproval;
                if (!stepUp)
                {
                    options.Mfa.AllowedFactors |=
                        StrongAuthenticationMethods.DeviceKeyApproval;
                }
            });

        ServiceCollection on = Services();
        Configure(on, stepUp);
        ServiceCollection off = Services(
            methods: StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.DeviceKey,
            approvals: false
        );
        Configure(off, stepUp);

        using ServiceProvider accepted = on.BuildServiceProvider();
        _ = accepted
            .GetRequiredService<IOptions<TasselliIdentityOptions>>()
            .Value;
        using ServiceProvider refused = off.BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                refused
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                    .Value
            );
        Assert.Contains("DeviceKeyApproval", error.Message);
    }

    [Fact]
    public void AnAllowedApprovalIsAStepUpMethodToo()
    {
        ServiceCollection services = Services();
        services.AddTasselliIdentityPolicy(options =>
        {
            options.AccountChange.Mode = AccountChangeMode.FreshFactor;
            options.Mfa.AllowedFactors |=
                StrongAuthenticationMethods.DeviceKeyApproval;
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                    .Value
            );
        Assert.Contains("StepUpMethods", error.Message);
    }

    [Fact]
    public void TheApprovalIsOffByDefault()
    {
        var identity = new TasselliIdentityOptions();

        Assert.False(
            (
                identity.StepUpMethods
                | identity.Mfa.AllowedFactors
                | new StrongAuthenticationOptions().Methods
                | new MfaPolicy().AllowedFactors
            ).HasFlag(StrongAuthenticationMethods.DeviceKeyApproval)
        );
    }

    [Fact]
    public void ThePushHoldsItsRanges()
    {
        var defaults = new ApprovalPushOptions();
        Assert.True(defaults.IsValid());
        Assert.Null(defaults.Relay);
        Assert.Equal(new(TimeSpan.FromHours(1), 5), defaults.WakeLimit);
        Assert.Equal(TimeSpan.FromHours(1), defaults.PauseAfterReport);

        Action<ApprovalPushOptions>[] accepted =
        [
            options => options.Relay = "https://relay.example.com",
            options => options.Relay = "https://relay.example.com:8443",
            options => options.PauseAfterReport = TimeSpan.Zero,
            options => options.PauseAfterReport = TimeSpan.FromHours(24),
        ];
        Action<ApprovalPushOptions>[] refused =
        [
            options => options.Relay = "",
            options => options.Relay = "http://relay.example.com",
            options => options.Relay = "https://relay.example.com/",
            options => options.Relay = "https://relay.example.com/v1/wake",
            options => options.Relay = "https://user@relay.example.com",
            options => options.PauseAfterReport = TimeSpan.FromTicks(-1),
            options => options.PauseAfterReport = TimeSpan.FromHours(24.1),
            options => options.WakeLimit = new(TimeSpan.FromHours(1), 0),
        ];
        Assert.All(accepted, change => Assert.True(Changed(change)));
        Assert.All(refused, change => Assert.False(Changed(change)));

        static bool Changed(Action<ApprovalPushOptions> change)
        {
            var options = new ApprovalPushOptions();
            change(options);
            return options.IsValid();
        }
    }

    [Fact]
    public void StartRefusesThePushWithoutARelayOrAWakerAndWithoutApprovals()
    {
        ServiceCollection none = Services();
        none.AddTasselliApprovalPush(_ => { });
        Refused(none, "ApprovalPushOptions.Relay");

        ServiceCollection path = Services();
        path.AddTasselliApprovalPush(options =>
            options.Relay = "https://relay.example.com/v1"
        );
        Refused(path, "Relay is an https origin");

        ServiceCollection alone = Services(
            methods: StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.DeviceKey,
            approvals: false
        );
        alone.AddTasselliApprovalPush(options =>
            options.Relay = "https://relay.example.com"
        );
        Refused(alone, "needs AddTasselliDeviceKeyApprovals");
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void StartAcceptsARelayOrAWakerInEitherOrder(bool own, bool first)
    {
        ServiceCollection services = Services();
        if (own && first)
        {
            services.AddScoped<IApprovalWaker, NoWaker>();
        }
        for (int call = 0; call < 2; call++)
        {
            services.AddTasselliApprovalPush(options =>
                options.Relay = own ? null : "https://relay.example.com"
            );
        }
        if (own && !first)
        {
            services.AddScoped<IApprovalWaker, NoWaker>();
        }
        Assert.Single(services, service =>
            service.ImplementationType == typeof(ApprovalWakeService)
        );
        using ServiceProvider provider = services.BuildServiceProvider();

        provider.GetRequiredService<IStartupValidator>().Validate();

        Assert.NotNull(DeviceKeySupport.From(provider)!.Approvals!.Push);
        using ServiceProvider without = Services().BuildServiceProvider();
        Assert.Null(DeviceKeySupport.From(without)!.Approvals!.Push);
    }

    private static void Refused(ServiceCollection services, string message)
    {
        using ServiceProvider provider = services.BuildServiceProvider();
        Exception error = Assert.ThrowsAny<Exception>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );
        Assert.Contains(message, error.ToString());
    }

    private static ServiceCollection Services(
        StrongAuthenticationMethods methods = Both,
        bool deviceKeys = true,
        bool approvals = true,
        bool approvalsFirst = false
    )
    {
        var services = new ServiceCollection();
        services.AddStrongAuthentication(options =>
        {
            options.Authority = "cloud";
            options.Issuer = "Test product";
            options.Methods = methods;
        });
        services.Configure<SessionHttpOptions>(options =>
        {
            options.BrowserOrigins = ["https://app.example.com"];
            options.NativeClients =
            [
                new("ios", NativePlatform.Ios, "com.example.app", [], []),
            ];
        });
        services.Configure<TasselliIdentityOptions>(options =>
            options.AccountChange.Mode = AccountChangeMode.FreshFactor
        );
        services.AddSingleton<
            IAuthenticationAttemptLimiter,
            RecordingLimiter
        >();
        if (approvals && approvalsFirst)
        {
            Approvals();
        }
        if (deviceKeys)
        {
            services.AddTasselliDeviceKeys(options =>
                options.Clients = ["ios"]
            );
        }
        if (approvals && !approvalsFirst)
        {
            Approvals();
        }
        return services;

        void Approvals() =>
            services.AddTasselliDeviceKeyApprovals(options =>
                options.Link = "https://app.example.com/approve"
            );
    }

    private static DeviceKeyApprovalOptions Valid() =>
        new() { Link = "https://app.example.com/approve" };

    private static byte[] Vector(
        DeviceKeyApprovalPurpose purpose = DeviceKeyApprovalPurpose.Action,
        string? action = "project.delete",
        string? confirmation = VectorConfirmation,
        string client = "ios",
        string keyId = VectorKeyId,
        string binding = VectorBinding,
        string approval = VectorApproval,
        string? requester = null,
        string origin = "https://app.example.com",
        string number = "47"
    ) =>
        DeviceKeyApprovalMessage.Write(
            purpose,
            client,
            keyId,
            binding,
            approval,
            VectorExpiry,
            requester
                ?? DeviceKeyApprovalMessage.RequesterHash(
                    VectorRequesterBinding
                ),
            origin,
            number,
            action,
            confirmation
        );

    private sealed class NoWaker : IApprovalWaker
    {
        public ValueTask<WakeOutcome> WakeAsync(
            string handle,
            TimeSpan expiresIn,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
