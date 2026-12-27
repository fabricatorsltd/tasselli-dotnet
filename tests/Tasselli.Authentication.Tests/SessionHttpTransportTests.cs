using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed class SessionHttpTransportTests
{
    private const string Allowed = "https://example.test";

    private const string Foreign = "https://evil.test";

    private readonly TimeProvider _clock = TimeProvider.System;

    [Fact]
    public void BrowserBeginRefusesPlainHttp()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.IsHttps = false;
        Rejected(() => transport.BeginBrowser(http));
    }

    [Fact]
    public void BrowserBeginRefusesAForeignOrigin()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Origin = Foreign;
        Rejected(() => transport.BeginBrowser(http));
    }

    [Fact]
    public void BrowserBeginKeepsAReadableBinding()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext first = Http();
        SessionClient client = transport.BeginBrowser(first);
        DefaultHttpContext second = Http();
        second.Request.Headers.Cookie = BindingCookie(transport, first);
        Assert.Equal(client, transport.BeginBrowser(second));
        Assert.False(second.Response.Headers.ContainsKey("Set-Cookie"));
    }

    [Fact]
    public void BrowserBeginRefusesARepeatedHeader()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Origin = new StringValues([Allowed, Allowed]);
        Rejected(() => transport.BeginBrowser(http));
    }

    [Fact]
    public void NativeBeginRefusesPlainHttp()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.IsHttps = false;
        Rejected(() => transport.BeginNative(http, "ios"));
    }

    [Fact]
    public void NativeBeginRefusesCookies()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie = "other=value";
        Rejected(() => transport.BeginNative(http, "ios"));
    }

    [Fact]
    public void NativeBeginRefusesAnOriginOutsideTheWebViews()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Origin = Allowed;
        Rejected(() => transport.BeginNative(http, "ios"));
    }

    [Theory]
    [InlineData(SessionHttpTransport.BindingHeader)]
    [InlineData("Authorization")]
    public void BrowserReadRefusesNativeCredentials(string header)
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = BrowserRequest(transport);
        http.Request.Headers[header] = "Bearer value";
        Rejected(() => transport.ReadClient(http, SessionProfile.Browser));
    }

    [Fact]
    public void BrowserReadRefusesAForeignOrigin()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = BrowserRequest(transport);
        http.Request.Headers.Origin = Foreign;
        Rejected(() => transport.ReadClient(http, SessionProfile.Browser));
    }

    [Fact]
    public void BrowserReadRefusesARepeatedBindingCookie()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext first = Http();
        transport.BeginBrowser(first);
        string cookie = BindingCookie(transport, first);
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie = cookie + "; " + cookie;
        Rejected(() => transport.ReadClient(http, SessionProfile.Browser));
    }

    // Another case, a character before the name, or the name inside another
    // value: these are other cookies, and the session is read beside them.
    [Theory]
    [InlineData("{1}={0}")]
    [InlineData("\u00A0{2}={0}")]
    [InlineData("\u00E9{2}={0}")]
    [InlineData("other=x,{2}={0}")]
    public void BrowserReadIgnoresACookieOfAnotherName(string format)
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext mine = Http();
        SessionClient expected = transport.BeginBrowser(mine);
        DefaultHttpContext second = Http();
        transport.BeginBrowser(second);
        string own = BindingCookie(transport, mine);
        string name = transport.BindingCookie;
        string other = string.Format(
            System.Globalization.CultureInfo.InvariantCulture,
            format,
            BindingCookie(transport, second)[(name.Length + 1)..],
            name.ToUpperInvariant(),
            name
        );

        foreach (
            string header in new[] { own + "; " + other, other + "; " + own }
        )
        {
            DefaultHttpContext http = Http();
            http.Request.Headers.Cookie = header;
            Assert.Equal(
                expected.Binding,
                transport.ReadClient(http, SessionProfile.Browser).Binding
            );
        }
        DefaultHttpContext alone = Http();
        alone.Request.Headers.Cookie = other;
        Rejected(() => transport.ReadClient(alone, SessionProfile.Browser));
    }

    [Fact]
    public void BrowserReadRefusesTheCookieInTwoHeaders()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext first = Http();
        transport.BeginBrowser(first);
        string cookie = BindingCookie(transport, first);
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie = new(["a=b;\t" + cookie, cookie]);
        Rejected(() => transport.ReadClient(http, SessionProfile.Browser));
    }

    [Fact]
    public void BrowserWriteRequiresAnOrigin()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = BrowserRequest(transport);
        SessionClient client = transport.ReadClient(
            http,
            SessionProfile.Browser
        );
        http.Request.Headers[SessionHttpTransport.CsrfHeader] =
            transport.CreateCsrf(client);
        Rejected(() => transport.ValidateBrowserWrite(http, client));
        http.Request.Headers.Origin = Allowed;
        transport.ValidateBrowserWrite(http, client);
    }

    [Theory]
    [InlineData("Bearer short")]
    [InlineData("Basic abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqr")]
    public void NativeAccessTokenRefusesAMalformedBearer(string header)
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Authorization = header;
        Rejected(() =>
            transport.AccessToken(
                http,
                new(SessionProfile.Native, "ios", "binding")
            )
        );
    }

    [Fact]
    public void ClientVersionNeedsDeviceCapture()
    {
        SessionHttpTransport transport = Transport();
        InvalidInformation(() =>
            transport.ReadLoginInformation(Http(), new(ClientVersion: "1.2.3"))
        );
    }

    [Fact]
    public void LocationNeedsLocationCapture()
    {
        SessionHttpTransport transport = Transport(options =>
            options.CaptureDeviceInformation = true
        );
        InvalidInformation(() =>
            transport.ReadLoginInformation(
                Http(),
                new(Location: new(45, 9, 20, _clock.GetUtcNow(), true))
            )
        );
    }

    [Fact]
    public void CapturedInformationIsValidated()
    {
        SessionHttpTransport transport = Transport(options =>
            options.CaptureDeviceInformation = true
        );
        InvalidInformation(() =>
            transport.ReadLoginInformation(Http(), new(DeviceName: "bad\nname"))
        );
    }

    [Fact]
    public void OptionCountsAndLengthsAreBoundedInclusively()
    {
        string[] origins =
        [
            .. Enumerable.Range(0, 10).Select(i => "https://s" + i + ".test"),
        ];
        NativeSessionClient[] clients =
        [
            .. Enumerable.Range(0, 20).Select(i => Ios("c" + i)),
        ];
        string[] views =
        [
            .. Enumerable.Range(0, 10).Select(i => "https://v" + i + ".test"),
        ];
        string fingerprint = string.Join(':', Enumerable.Repeat("AB", 32));
        string[] fingerprints = [.. Enumerable.Repeat(fingerprint, 5)];
        string application = "com." + new string('a', 196);

        Assert.True(Valid(options => options.BrowserOrigins = origins));
        Assert.False(
            Valid(options =>
                options.BrowserOrigins = [.. origins, "https://s10.test"]
            )
        );
        Assert.False(Valid(options => options.BrowserOrigins = []));
        Assert.True(Valid(options => options.NativeClients = clients));
        Assert.False(
            Valid(options => options.NativeClients = [.. clients, Ios("c20")])
        );
        Assert.True(
            Valid(options =>
                options.NativeClients = [Ios(new string('i', 128))]
            )
        );
        Assert.False(
            Valid(options =>
                options.NativeClients = [Ios(new string('i', 129))]
            )
        );
        Assert.True(
            Valid(options =>
                options.NativeClients = [
                    Ios("ios") with
                    {
                        WebViewOrigins = views,
                    },
                ]
            )
        );
        Assert.False(
            Valid(options =>
                options.NativeClients = [
                    Ios("ios") with
                    {
                        WebViewOrigins = [.. views, "https://v10.test"],
                    },
                ]
            )
        );
        Assert.True(
            Valid(options =>
                options.NativeClients = [
                    Ios("ios") with
                    {
                        ApplicationId = application,
                    },
                ]
            )
        );
        Assert.False(
            Valid(options =>
                options.NativeClients = [
                    Ios("ios") with
                    {
                        ApplicationId = application + "a",
                    },
                ]
            )
        );
        Assert.True(
            Valid(options => options.NativeClients = [Android(fingerprints)])
        );
        Assert.False(
            Valid(options =>
                options.NativeClients = [
                    Android([.. fingerprints, fingerprint]),
                ]
            )
        );
        Assert.False(Valid(options => options.NativeClients = [Android([])]));
        Assert.True(Valid(options => options.CookiePrefix = "__Host-a"));
        Assert.False(Valid(options => options.CookiePrefix = "__Host-"));
        Assert.True(
            Valid(options =>
                options.CookiePrefix = "__Host-" + new string('a', 73)
            )
        );
        Assert.False(
            Valid(options =>
                options.CookiePrefix = "__Host-" + new string('a', 74)
            )
        );
    }

    [Fact]
    public void LifetimesAreBoundedInclusively()
    {
        var tick = TimeSpan.FromTicks(1);

        Assert.True(
            Valid(options => options.ContextLifetime = TimeSpan.FromMinutes(1))
        );
        Assert.False(
            Valid(options =>
                options.ContextLifetime = TimeSpan.FromMinutes(1) - tick
            )
        );
        Assert.True(
            Valid(options => options.ContextLifetime = TimeSpan.FromDays(90))
        );
        Assert.False(
            Valid(options =>
                options.ContextLifetime = TimeSpan.FromDays(90) + tick
            )
        );
        Assert.True(
            Valid(options => options.CsrfLifetime = TimeSpan.FromMinutes(1))
        );
        Assert.False(
            Valid(options =>
                options.CsrfLifetime = TimeSpan.FromMinutes(1) - tick
            )
        );
        Assert.True(
            Valid(options => options.CsrfLifetime = TimeSpan.FromHours(1))
        );
        Assert.False(
            Valid(options =>
                options.CsrfLifetime = TimeSpan.FromHours(1) + tick
            )
        );
    }

    [Fact]
    public void ACsrfTokenEndsExactlyAtItsLifetime()
    {
        var clock = new ManualClock();
        SessionHttpTransport transport = Transport(clock: clock);
        DefaultHttpContext http = BrowserRequest(transport);
        http.Request.Headers.Origin = Allowed;
        SessionClient client = transport.ReadClient(
            http,
            SessionProfile.Browser
        );
        http.Request.Headers[SessionHttpTransport.CsrfHeader] =
            transport.CreateCsrf(client);

        clock.Now += TimeSpan.FromMinutes(30) - TimeSpan.FromTicks(1);
        transport.ValidateBrowserWrite(http, client);
        clock.Now += TimeSpan.FromTicks(1);

        Assert.Equal(
            "Authentication.CsrfRejected",
            Assert
                .Throws<StrongAuthenticationException>(() =>
                    transport.ValidateBrowserWrite(http, client)
                )
                .Code
        );
    }

    // The user agent is read as sent; the login rules then cap it at 512.
    [Theory]
    [InlineData(0, "Authentication.ClientRejected")]
    [InlineData(8192, "Authentication.InvalidLoginInformation")]
    [InlineData(8193, "Authentication.ClientRejected")]
    public void AHeaderIsReadFromOneToEightThousandCharacters(
        int length,
        string code
    )
    {
        SessionHttpTransport transport = Transport(options =>
            options.CaptureUserAgent = true
        );
        DefaultHttpContext http = Http();
        http.Request.Headers.UserAgent = new string('u', length);

        Assert.Equal(
            code,
            Assert
                .Throws<StrongAuthenticationException>(() =>
                    transport.ReadLoginInformation(http, null)
                )
                .Code
        );
    }

    [Fact]
    public void ASealedValueOfExactlyEightThousandCharactersIsRead()
    {
        SessionHttpTransport transport = Transport(
            protector: new PlainProtector()
        );
        DefaultHttpContext http = BrowserRequest(transport);
        http.Request.Headers.Origin = Allowed;
        SessionClient client = transport.ReadClient(
            http,
            SessionProfile.Browser
        );
        string csrf = transport.CreateCsrf(client);
        string longest = PlainProtector.Padded(csrf, 6144);

        Assert.Equal(8192, longest.Length);
        http.Request.Headers[SessionHttpTransport.CsrfHeader] = longest;
        transport.ValidateBrowserWrite(http, client);
        http.Request.Headers[SessionHttpTransport.CsrfHeader] =
            PlainProtector.Padded(csrf, 6145);
        Rejected(() => transport.ValidateBrowserWrite(http, client));
    }

    private static bool Valid(Action<SessionHttpOptions> configure)
    {
        var options = new SessionHttpOptions { BrowserOrigins = [Allowed] };
        configure(options);
        return options.IsValid();
    }

    private static NativeSessionClient Ios(string id) =>
        new(id, NativePlatform.Ios, "TEAM123456.com.example.ios", [], []);

    private static NativeSessionClient Android(string[] fingerprints) =>
        new(
            "android",
            NativePlatform.Android,
            "com.example.android",
            fingerprints,
            []
        );

    private SessionHttpTransport Transport(
        Action<SessionHttpOptions>? configure = null,
        TimeProvider? clock = null,
        IAuthenticationStateProtector? protector = null
    )
    {
        var options = new SessionHttpOptions
        {
            BrowserOrigins = [Allowed],
            NativeClients =
            [
                new(
                    "ios",
                    NativePlatform.Ios,
                    "TEAM123456.com.example.ios",
                    [],
                    ["capacitor://localhost"]
                ),
            ],
        };
        configure?.Invoke(options);
        return new SessionHttpTransport(
            protector
                ?? new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                ),
            Options.Create(options),
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            clock ?? _clock
        );
    }

    private static DefaultHttpContext Http()
    {
        var http = new DefaultHttpContext();
        http.Request.IsHttps = true;
        return http;
    }

    private static DefaultHttpContext BrowserRequest(
        SessionHttpTransport transport
    )
    {
        DefaultHttpContext first = Http();
        transport.BeginBrowser(first);
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie = BindingCookie(transport, first);
        return http;
    }

    private static string BindingCookie(
        SessionHttpTransport transport,
        DefaultHttpContext http
    ) =>
        Assert
            .Single(http.Response.Headers.SetCookie, value =>
                value!.StartsWith(
                    transport.BindingCookie + "=",
                    StringComparison.Ordinal
                )
            )!
            .Split(';')[0];

    private static void Rejected(Action action) =>
        Assert.Equal(
            "Authentication.ClientRejected",
            Assert.Throws<StrongAuthenticationException>(action).Code
        );

    private static void InvalidInformation(Action action) =>
        Assert.Equal(
            "Authentication.InvalidLoginInformation",
            Assert.Throws<StrongAuthenticationException>(action).Code
        );

    // Readable sealing, so a test can pad a sealed value to an exact length.
    private sealed class PlainProtector : IAuthenticationStateProtector
    {
        public static string Padded(string value, int bytes)
        {
            byte[] decoded = WebEncoders.Base64UrlDecode(value);
            return WebEncoders.Base64UrlEncode([
                .. decoded,
                .. Enumerable.Repeat((byte)' ', bytes - decoded.Length),
            ]);
        }

        public string Protect(string purpose, string plaintext) =>
            WebEncoders.Base64UrlEncode(
                Encoding.UTF8.GetBytes(purpose + "|" + plaintext)
            );

        public string Unprotect(string purpose, string protectedValue)
        {
            string text = Encoding.UTF8.GetString(
                WebEncoders.Base64UrlDecode(protectedValue)
            );
            return text.StartsWith(purpose + "|", StringComparison.Ordinal)
                ? text[(purpose.Length + 1)..]
                : throw new CryptographicException("Another purpose.");
        }
    }
}
