using System.Reflection;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002: how the transport reads the remembered factor of a request and
// writes the cookie of the browser profile.
public sealed class SessionHttpTransportRememberedFactorTests
{
    private const string Secret = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

    private const string Other = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkj";

    private static readonly DateTimeOffset Now = new(
        2026,
        1,
        1,
        12,
        0,
        0,
        TimeSpan.Zero
    );

    [Fact]
    public void AValidCookieIsReadEvenAmongCookiesWhoseNamesStartWithIt()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie =
            transport.RememberedFactorCookie
            + "="
            + Secret
            + "; "
            + transport.RememberedFactorCookie
            + "-other=1";

        Assert.Equal(Secret, Read(transport, http));
    }

    [Fact]
    public void ACookieThatDiffersInCaseIsAnotherCookie()
    {
        SessionHttpTransport transport = Transport();
        string name = transport.RememberedFactorCookie;
        string other = name.ToUpperInvariant() + "=" + Other;
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie = name + "=" + Secret + "; " + other;
        Assert.Equal(Secret, Read(transport, http));

        http = Http();
        http.Request.Headers.Cookie = other;
        Assert.Null(Read(transport, http));
        Assert.False(transport.HasRememberedFactorCookie(http));
        http.Request.Headers[SessionHttpTransport.RememberedFactorHeader] =
            Secret;
        Assert.Equal(Secret, Read(transport, http));
    }

    [Fact]
    public void AValidHeaderIsReadAlone()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers[SessionHttpTransport.RememberedFactorHeader] =
            Secret;

        Assert.Equal(Secret, Read(transport, http));
    }

    [Fact]
    public void ARepeatedCookieOfTheSameNamePresentsNothing()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie =
            transport.RememberedFactorCookie
            + "="
            + Secret
            + "; "
            + transport.RememberedFactorCookie
            + "="
            + Secret;

        Assert.Null(Read(transport, http));
    }

    [Fact]
    public void ARepeatedCookieNeverFallsBackToAValidHeader()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie =
            transport.RememberedFactorCookie
            + "="
            + Secret
            + "; "
            + transport.RememberedFactorCookie
            + "="
            + Other;
        http.Request.Headers[SessionHttpTransport.RememberedFactorHeader] =
            Secret;

        Assert.Null(Read(transport, http));
    }

    [Fact]
    public void ARepeatedHeaderNeverFallsBackToAValidCookie()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie =
            transport.RememberedFactorCookie + "=" + Secret;
        http.Request.Headers[SessionHttpTransport.RememberedFactorHeader] =
            new StringValues([Secret, Secret]);

        Assert.Null(Read(transport, http));
    }

    [Fact]
    public void ACookieAndAHeaderThatAgreePresentTheirSecret()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie =
            transport.RememberedFactorCookie + "=" + Secret;
        http.Request.Headers[SessionHttpTransport.RememberedFactorHeader] =
            Secret;

        Assert.Equal(Secret, Read(transport, http));
    }

    [Fact]
    public void ACookieAndAHeaderThatDifferPresentNothing()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();
        http.Request.Headers.Cookie =
            transport.RememberedFactorCookie + "=" + Secret;
        http.Request.Headers[SessionHttpTransport.RememberedFactorHeader] =
            Other;

        Assert.Null(Read(transport, http));
    }

    [Fact]
    public void AGrantAtItsExpiryOrPastItWritesNoCookie()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext atExpiry = Http();
        DefaultHttpContext past = Http();

        Write(transport, atExpiry, Secret, Now);
        Write(transport, past, Secret, Now.AddSeconds(-1));

        Assert.False(atExpiry.Response.Headers.ContainsKey("Set-Cookie"));
        Assert.False(past.Response.Headers.ContainsKey("Set-Cookie"));
    }

    [Fact]
    public void AGrantInTheFutureWritesAStrictCookieForTheTimeItHasLeft()
    {
        SessionHttpTransport transport = Transport();
        DefaultHttpContext http = Http();

        Write(transport, http, Secret, Now.AddSeconds(1));

        string cookie = Assert.Single(http.Response.Headers.SetCookie)!;
        Assert.Contains("max-age=1", cookie, StringComparison.Ordinal);
    }

    [Fact]
    public void BothCookiesSurviveAConsentPolicyBecauseTheyAreEssential()
    {
        SessionHttpTransport transport = Transport();
        CapturingCookies captured = new();
        DefaultHttpContext http = Http();
        http.Features.Set<IResponseCookiesFeature>(captured);
        transport.BeginBrowser(http);
        Write(transport, http, Secret, Now.AddDays(1));

        Assert.Equal(2, captured.Options.Count);
        Assert.All(captured.Options, options =>
            Assert.True(options.IsEssential)
        );
    }

    // The two members are internal and the assembly shows none to the tests.
    private static string? Read(
        SessionHttpTransport transport,
        HttpContext http
    ) =>
        (string?)
            typeof(SessionHttpTransport)
                .GetMethod(
                    "ReadRememberedFactor",
                    BindingFlags.Instance | BindingFlags.NonPublic
                )!
                .Invoke(transport, [http]);

    private static void Write(
        SessionHttpTransport transport,
        HttpContext http,
        string secret,
        DateTimeOffset expiresAt
    ) =>
        typeof(SessionHttpTransport)
            .GetMethod(
                "WriteRememberedFactor",
                BindingFlags.Instance | BindingFlags.NonPublic
            )!
            .Invoke(transport, [http, secret, expiresAt]);

    private static DefaultHttpContext Http()
    {
        var http = new DefaultHttpContext();
        http.Request.IsHttps = true;
        return http;
    }

    private static SessionHttpTransport Transport() =>
        new(
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            ),
            Options.Create(
                new SessionHttpOptions
                {
                    BrowserOrigins = ["https://example.test"],
                }
            ),
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            new FixedTime()
        );

    private sealed class FixedTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class CapturingCookies
        : IResponseCookiesFeature,
            IResponseCookies
    {
        public List<CookieOptions> Options { get; } = [];

        public IResponseCookies Cookies => this;

        public void Append(string key, string value) =>
            Options.Add(new CookieOptions());

        public void Append(string key, string value, CookieOptions options) =>
            Options.Add(options);

        public void Delete(string key) { }

        public void Delete(string key, CookieOptions options) { }
    }
}
