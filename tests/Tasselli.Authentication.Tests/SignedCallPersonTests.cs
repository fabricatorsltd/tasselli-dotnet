using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// Who a signed call can be made for, from the sessions of a real host.
public sealed partial class SessionHttpTests
{
    private const string CallRoute = "/fixture/signed-call";

    [Fact]
    public async Task ASignedCallIsForThePersonOfAnOrdinarySessionOnly()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer(), map: MapCall);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller person = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Browser,
            device
        );

        JsonElement call = await JsonOkAsync(await person.SendAsync(CallRoute));
        Caller staff = await ImpersonatingAsync(
            host,
            SessionProfile.Browser,
            device
        );
        JsonElement refused = await JsonOkAsync(
            await staff.SendAsync(CallRoute)
        );
        using HttpResponseMessage nobody = await host.Client.GetAsync(
            new Uri(CallRoute, UriKind.Relative)
        );
        JsonElement missing = await JsonOkAsync(nobody);

        Assert.Equal("cloud", call.GetProperty("authority").GetString());
        Assert.Equal(
            TestUserIds.Text("user-1"),
            call.GetProperty("userId").GetString()
        );
        Assert.Equal("acct-1", call.GetProperty("account").GetString());
        Assert.Equal(
            ImpersonationRefusedError.DefaultCode,
            refused.GetProperty("code").GetString()
        );
        Assert.Equal(
            "tasselli.signed-call",
            refused.GetProperty("action").GetString()
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            missing.GetProperty("code").GetString()
        );
    }

    [Fact]
    public async Task ASignedCallIsRefusedInARestrictedSession()
    {
        await using var host = new HttpFixture();
        host.State.Principals.Restriction = EnrollmentOnly;
        await host.StartAsync(map: MapCall);
        Caller person = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement refused = await JsonOkAsync(
            await person.SendAsync(CallRoute)
        );

        Assert.Equal(
            "Authentication.SessionRestricted",
            refused.GetProperty("code").GetString()
        );
    }

    // Admits a restricted session and nobody, so that only
    // GetSignedCallPerson can refuse them.
    private static void MapCall(WebApplication app) =>
        app.MapGet(CallRoute, (HttpContext http) =>
            {
                try
                {
                    SignedCallPerson person = http.GetSignedCallPerson(
                        "acct-1"
                    );
                    return Results.Ok(
                        new
                        {
                            authority = person.Subject.Authority,
                            userId = person.Subject.UserId.ToString("D"),
                            account = person.AccountId,
                        }
                    );
                }
                catch (StrongAuthenticationException error)
                {
                    return Results.Ok(
                        new
                        {
                            code = error.Code,
                            action = (
                                error.ClientError as ImpersonationRefusedError
                            )?.Action,
                        }
                    );
                }
            })
            .AllowAnonymous()
            .AllowRestrictedSession();
}
