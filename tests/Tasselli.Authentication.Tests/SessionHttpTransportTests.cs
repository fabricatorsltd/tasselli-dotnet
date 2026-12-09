using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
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

    private SessionHttpTransport Transport(
        Action<SessionHttpOptions>? configure = null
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
            new DataProtectionAuthenticationStateProtector(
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
            _clock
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
}
