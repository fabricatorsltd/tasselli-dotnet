using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// An Android app that shows the site in a WebView signs as the app, so the
// browser session's credential carries the app's origin.
public sealed class AndroidWebViewPasskeyTests
{
    private const string Enrollment =
        "/auth/identity/factors/passkeys/enrollment";
    private const string StepUp = "/auth/identity/step-up/passkey";
    private const string SignIn = "/auth/identity/passkey-login/browser";
    private const string Web = LoginHost.Origin;

    // SHA-256 values of repeated 0x11 and 0x22 bytes.
    private const string App =
        "android:apk-key-hash:ERERERERERERERERERERERERERERERERERERERERERE";
    private const string OtherApp =
        "android:apk-key-hash:IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI";

    public static TheoryData<string[], string, bool> Origins =>
        new()
        {
            { [App], App, true },
            { [App], Web, true },
            { [App, OtherApp], OtherApp, true },
            { [App], OtherApp, false },
            { [], App, false },
            { [], Web, true },
        };

    [Theory]
    [MemberData(nameof(Origins))]
    public async Task EveryBrowserCeremonyAcceptsOnlyListedOrigins(
        string[] listed,
        string origin,
        bool accepted
    )
    {
        await using LoginHost host = await HostAsync(listed);
        // The same key under two origins: the first enrolls where the second
        // may be refused.
        using var web = new PasskeyTests.SoftwareAuthenticator(Web);
        using PasskeyTests.SoftwareAuthenticator app = web.Clone(false, origin);
        LoginClient caller = await host.ClientAsync(SessionProfile.Browser);
        caller.Remember(await LoginHost.ValueAsync(await caller.LoginAsync()));

        JsonElement begin = await BeginAsync(caller, Enrollment);
        await AssertAsync(
            accepted,
            caller,
            Enrollment + "/complete",
            begin,
            app.Register(PublicKey(begin))
        );
        if (!accepted)
        {
            begin = await BeginAsync(caller, Enrollment);
            await AssertAsync(
                true,
                caller,
                Enrollment + "/complete",
                begin,
                web.Register(PublicKey(begin))
            );
        }

        begin = await BeginAsync(caller, StepUp);
        await AssertAsync(
            accepted,
            caller,
            StepUp + "/complete",
            begin,
            app.Assert(PublicKey(begin))
        );

        LoginClient passwordless = await host.ClientAsync(
            SessionProfile.Browser
        );
        begin = await BeginAsync(passwordless, SignIn + "/begin");
        await AssertAsync(
            accepted,
            passwordless,
            SignIn + "/complete",
            begin,
            app.Assert(PublicKey(begin))
        );

        LoginClient second = await host.ClientAsync(SessionProfile.Browser);
        JsonElement prompt = await LoginHost.ValueAsync(
            await second.LoginAsync()
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        begin = await LoginHost.ValueAsync(
            await second.PostAsync(
                second.Path("/second-factor/passkey"),
                new { continuation }
            )
        );
        await AssertAsync(
            accepted,
            second,
            second.Path("/second-factor/passkey/complete"),
            begin,
            app.Assert(PublicKey(begin)),
            continuation
        );
    }

    // The list is for browser sessions: a native client keeps the origins of
    // its own platform.
    [Fact]
    public async Task ANativeSessionDoesNotUseTheBrowserList()
    {
        await using LoginHost host = await HostAsync([App]);
        using var app = new PasskeyTests.SoftwareAuthenticator(App);
        LoginClient caller = await host.ClientAsync(SessionProfile.Native);
        caller.Remember(await LoginHost.ValueAsync(await caller.LoginAsync()));

        JsonElement begin = await BeginAsync(caller, Enrollment);
        await AssertAsync(
            false,
            caller,
            Enrollment + "/complete",
            begin,
            app.Register(PublicKey(begin))
        );
    }

    [Theory]
    [InlineData("challenge")]
    [InlineData("rp")]
    [InlineData("crossOrigin")]
    public async Task AListedOriginSkipsNoOtherCheck(string failure)
    {
        await using LoginHost host = await HostAsync([App]);
        using var app = new PasskeyTests.SoftwareAuthenticator(App);
        LoginClient caller = await host.ClientAsync(SessionProfile.Browser);
        caller.Remember(await LoginHost.ValueAsync(await caller.LoginAsync()));

        JsonElement begin = await BeginAsync(caller, Enrollment);
        await AssertAsync(
            false,
            caller,
            Enrollment + "/complete",
            begin,
            app.Register(PublicKey(begin), failure)
        );
    }

    [Theory]
    [InlineData(App, true)]
    // Padding, the standard alphabet, hex, unused bits set, a short or a long
    // hash, no hash, another scheme or case, a wildcard, a web origin.
    [InlineData(App + "=", false)]
    [InlineData(
        "android:apk-key-hash:+RERERERERERERERERERERERERERERERERERERERERE",
        false
    )]
    [InlineData(
        "android:apk-key-hash:1111111111111111111111111111111111111111111111111111111111111111",
        false
    )]
    [InlineData(
        "android:apk-key-hash:ERERERERERERERERERERERERERERERERERERERERERF",
        false
    )]
    [InlineData(
        "android:apk-key-hash:ERERERERERERERERERERERERERERERERERERERERER",
        false
    )]
    [InlineData(App + "E", false)]
    [InlineData(
        "android:apk-key-hash: RERERERERERERERERERERERERERERERERERERERERE",
        false
    )]
    [InlineData("android:apk-key-hash:", false)]
    [InlineData(
        "ANDROID:apk-key-hash:ERERERERERERERERERERERERERERERERERERERERERE",
        false
    )]
    [InlineData("android:apk-key-hash:*", false)]
    [InlineData("*", false)]
    [InlineData(Web, false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void AndroidOriginsAreWellFormed(string? origin, bool valid) =>
        Assert.Equal(valid, Options([origin!]).IsValid());

    [Fact]
    public void AndroidOriginsAreBounded()
    {
        string[] ten = [.. Enumerable.Repeat(App, 10)];
        Assert.True(Options([]).IsValid());
        Assert.True(Options(ten).IsValid());
        Assert.False(Options([.. ten, App]).IsValid());
        Assert.False(Options(null!).IsValid());
    }

    [Fact]
    public async Task AMalformedAndroidOriginStopsTheHost() =>
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            HostAsync([App + "="])
        );

    private static NativePasskeyOptions Options(string[] origins) =>
        new()
        {
            RelyingPartyId = "example.test",
            Origins = [Web],
            BrowserAndroidOrigins = origins,
        };

    private static async Task<LoginHost> HostAsync(string[] origins)
    {
        LoginHost host = await LoginHost.StartAsync(services: services =>
        {
            services.Configure<StrongAuthenticationOptions>(options =>
                options.Methods |= StrongAuthenticationMethods.Passkey
            );
            services.AddNativePasskeys(options =>
            {
                options.RelyingPartyId = "example.test";
                options.Origins = [Web];
                options.BrowserAndroidOrigins = origins;
            });
        });
        await host.SeedAsync();
        return host;
    }

    private static string PublicKey(JsonElement begin) =>
        begin.GetProperty("publicKey").GetRawText();

    private static async Task<JsonElement> BeginAsync(
        LoginClient client,
        string path
    ) => await LoginHost.ValueAsync(await client.PostAsync(path, new { }));

    private static async Task AssertAsync(
        bool accepted,
        LoginClient client,
        string path,
        JsonElement begin,
        string credentialJson,
        string? continuation = null
    )
    {
        using var credential = JsonDocument.Parse(credentialJson);
        Dictionary<string, object?> body = new()
        {
            ["challengeId"] = begin.GetProperty("challengeId").GetString(),
            ["credential"] = credential.RootElement.Clone(),
        };
        if (path.StartsWith(Enrollment, StringComparison.Ordinal))
        {
            body["name"] = "Phone";
        }
        else if (!path.StartsWith(StepUp, StringComparison.Ordinal))
        {
            body["requestId"] = InteractiveSessionService.NewRequestId();
        }
        if (continuation is not null)
        {
            body["continuation"] = continuation;
        }
        using HttpResponseMessage response = await client.PostAsync(path, body);
        string text = await response.Content.ReadAsStringAsync();
        if (accepted)
        {
            Assert.True(response.IsSuccessStatusCode, path + " " + text);
            using var json = JsonDocument.Parse(text);
            JsonElement value = json.RootElement.GetProperty("value");
            if (value.TryGetProperty("csrfToken", out _))
            {
                client.Remember(value);
            }
            return;
        }
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Authentication.InvalidProof", text);
    }
}
