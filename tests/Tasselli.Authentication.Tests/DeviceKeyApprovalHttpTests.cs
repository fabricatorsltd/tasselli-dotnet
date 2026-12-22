using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0011 over HTTP: what /state, the action filter and a refusal name as a
// method of a browser whose subject holds only a device key.
public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnActionOffersTheApprovalToABrowserWhosePolicyAllowsIt(
        bool allowed
    )
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(
            host,
            projects,
            more: ApprovalServices,
            identity: ApprovalIdentity(allowed)
        );
        using ECDsa key = NewDeviceKey();
        Guid id = projects.Add("Billing API");
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        Caller android = await Caller.LoginAsync(
            host,
            SessionProfile.Native,
            "android"
        );
        await SeedDeviceKeyAsync(host, key, "ios");
        string path = "/projects/" + id + "/delete";

        Assert.True(await ElsewhereAsync(android, path));
        if (!allowed)
        {
            Assert.True(await ElsewhereAsync(browser, path));
            return;
        }
        JsonElement challenge = await ChallengeAsync(
            await browser.SendAsync(path, new { })
        );
        Assert.Equal(
            ["deviceKeyApproval"],
            Strings(challenge.GetProperty("methods"))
        );
        await SeedTotpAsync(host);
        Assert.Equal(
            ["deviceKeyApproval", "totp"],
            Strings(
                (
                    await ChallengeAsync(await browser.SendAsync(path, new { }))
                ).GetProperty("methods")
            )
        );
        // The phone itself, and any other native client, never.
        Assert.Equal(
            ["totp"],
            Strings(
                (
                    await ChallengeAsync(await android.SendAsync(path, new { }))
                ).GetProperty("methods")
            )
        );
    }

    [Fact]
    public async Task AnActionThatAsksPhishingResistantOffersNoApproval()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(
            host,
            projects,
            more: ApprovalServices,
            identity: ApprovalIdentity(true),
            map: app =>
                app.MapPost("/resistant/{id:guid}", (Guid id) =>
                        Results.NoContent()
                    )
                    .RequireTasselliActionConfirmation(
                        "project.resistant",
                        action =>
                        {
                            Acknowledge(action, projects);
                            action.Assurance = new(
                                AuthenticationAssurance.PhishingResistant,
                                TimeSpan.FromMinutes(5)
                            );
                        }
                    )
        );
        using ECDsa key = NewDeviceKey();
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        await SeedDeviceKeyAsync(host, key, "ios");

        using HttpResponseMessage refused = await browser.SendAsync(
            "/resistant/" + projects.Add("Billing API"),
            new { }
        );

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        string body = await refused.Content.ReadAsStringAsync();
        Assert.Contains(
            "Authentication.MfaSetupRequired",
            body,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "deviceKeyApproval",
            body,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task StateNamesTheApprovalOnABrowserWhosePolicyAllowsIt(
        bool required,
        bool allowed
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            options =>
            {
                ApprovalIdentity(allowed)(options);
                options.Mfa.Required = required;
                options.AllowRecoverySessions = true;
                options.AllowRecoveryFactorReplacement = true;
            },
            more: ApprovalServices
        );
        using ECDsa key = NewDeviceKey();
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        Caller android = await Caller.LoginAsync(
            host,
            SessionProfile.Native,
            "android"
        );
        await SeedDeviceKeyAsync(host, key, "ios");

        JsonElement state = await ValueAsync(
            await browser.SendAsync(Identity + "/state")
        );
        JsonElement mfa = state.GetProperty("mfa");
        Assert.Equal(
            allowed,
            Strings(mfa.GetProperty("allowedFactors"))
                .Contains("deviceKeyApproval")
        );
        Assert.Equal(
            required && !allowed,
            mfa.GetProperty("setupRequired").GetBoolean()
        );
        Assert.Equal(
            required && !allowed,
            mfa.TryGetProperty("factorElsewhere", out _)
        );
        JsonElement stepUp = state.GetProperty("stepUp");
        Assert.Equal(
            required && allowed ? "multiFactor" : "primary",
            stepUp.GetProperty("assurance").GetString()
        );
        Assert.Equal(
            (allowed, required) switch
            {
                (true, true) => ["deviceKeyApproval"],
                (true, false) => ["deviceKeyApproval", "primary"],
                _ => ["primary"],
            },
            Strings(stepUp.GetProperty("methods"))
        );

        JsonElement other = await ValueAsync(
            await android.SendAsync(Identity + "/state")
        );
        Assert.DoesNotContain(
            "deviceKeyApproval",
            other.GetRawText(),
            StringComparison.Ordinal
        );
    }

    private static async Task<bool> ElsewhereAsync(Caller caller, string path)
    {
        using HttpResponseMessage refused = await caller.SendAsync(
            path,
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        using var json = JsonDocument.Parse(
            await refused.Content.ReadAsStringAsync()
        );
        JsonElement error = json.RootElement.GetProperty("error");
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            error.GetProperty("code").GetString()
        );
        return error.TryGetProperty("factorElsewhere", out JsonElement hint)
            && hint.GetBoolean();
    }

    private static Action<TasselliIdentityOptions> ApprovalIdentity(
        bool allowed
    ) =>
        DeviceKeyIdentity(options =>
        {
            options.StepUpMethods |=
                StrongAuthenticationMethods.DeviceKeyApproval;
            options.AccountChange.Mode = AccountChangeMode.FreshFactor;
            if (allowed)
            {
                options.Mfa.AllowedFactors |=
                    StrongAuthenticationMethods.DeviceKeyApproval;
            }
        });

    private static void ApprovalServices(IServiceCollection services)
    {
        DeviceKeyServices(services);
        services.Configure<StrongAuthenticationOptions>(options =>
            options.Methods |= StrongAuthenticationMethods.DeviceKeyApproval
        );
        services.AddTasselliDeviceKeyApprovals(options =>
            options.Link = "https://app.example.com/approve"
        );
    }
}
