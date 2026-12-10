using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The association documents' host check, the revocation step-up refusal
// inside impersonation, the tenant MFA check without a session, the
// restriction opt-in and handler and a second identity registration.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task AssociationDocumentsAnswerOnlyTheRelyingPartyOverHttps()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        foreach (
            string path in new[]
            {
                "/.well-known/apple-app-site-association",
                "/.well-known/assetlinks.json",
            }
        )
        {
            using (HttpResponseMessage served = await host.SendAsync(path))
            {
                served.EnsureSuccessStatusCode();
                Assert.Equal(
                    "public, max-age=3600",
                    served.Headers.CacheControl?.ToString()
                );
            }
            // No exception handler here: the refusal reaches the client.
            foreach (
                Func<Task<HttpResponseMessage>> send in new Func<
                    Task<HttpResponseMessage>
                >[]
                {
                    () => host.SendAsync(path, insecure: true),
                    () =>
                        host.Client.GetAsync(
                            "https://login.example.test" + path
                        ),
                }
            )
            {
                BadHttpRequestException refused =
                    await Assert.ThrowsAsync<BadHttpRequestException>(send);
                Assert.Equal(
                    StatusCodes.Status400BadRequest,
                    refused.StatusCode
                );
                Assert.Equal("Invalid relying-party host.", refused.Message);
            }
        }
    }

    // A proof longer than any the service accepts: the impersonation
    // refusal comes before the proof is read.
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARevocationProofInsideImpersonationIsRefusedBeforeItIsRead(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(host, profile, device);

        foreach (
            string route in new[]
            {
                "/revoke-all",
                "/revoke-others",
                "/revoke/" + Guid.NewGuid(),
            }
        )
        {
            Assert.Equal(
                (HttpStatusCode.Conflict, (string?)null),
                await RefusalAsync(
                    await caller.SendAsync(
                        "/auth/session/" + caller.Path + route,
                        new { },
                        (StepUpHeader, new string('a', 129))
                    )
                )
            );
        }
    }

    [Fact]
    public async Task TenantMfaWithoutASessionIsUnauthorized()
    {
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                new DefaultHttpContext().RequireTasselliTenantMfaAsync("open")
            );

        Assert.Equal("Authentication.Unauthorized", error.Code);
        Assert.Equal("Authentication.Unauthorized", error.ClientError?.Code);
        Assert.Equal(
            StatusCodes.Status401Unauthorized,
            ErrorHttpStatus.Resolve(error.ClientError!)
        );
    }

    [Fact]
    public void AnUndefinedRestrictionKindCannotBeAllowed()
    {
        Assert.Equal(
            "kinds",
            Assert
                .Throws<ArgumentOutOfRangeException>(() =>
                    new AllowRestrictedSessionAttribute(
                        SessionRestrictionKind.EnrollmentOnly,
                        (SessionRestrictionKind)99
                    )
                )
                .ParamName
        );
    }

    // Without a TasselliSession the requirement fails outright, with no
    // restriction reason, rather than staying unmet.
    [Fact]
    public async Task TheUnrestrictedRequirementFailsARequestWithoutASession()
    {
        foreach (
            object? resource in new object?[] { new DefaultHttpContext(), null }
        )
        {
            var context = new AuthorizationHandlerContext(
                [new UnrestrictedSessionRequirement()],
                new(),
                resource
            );

            await new UnrestrictedSessionHandler().HandleAsync(context);

            Assert.True(context.HasFailed);
            Assert.False(context.HasSucceeded);
            Assert.Empty(context.FailureReasons);
        }
    }

    // A second AddTasselliIdentity, for example from a module, wraps the
    // CORS provider once and passes the start check.
    [Fact]
    public void ASecondIdentityRegistrationWrapsTheCorsProviderOnce()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IAuthenticationFactsSource>(
            new IdentityFactsSource()
        );
        services.AddTasselliIdentity(_ => { }, passwords: false);
        services.AddTasselliIdentity(_ => { }, passwords: false);

        Assert.Equal(
            2,
            services.Count(item =>
                item.ServiceType == typeof(ICorsPolicyProvider)
            )
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        provider.GetRequiredService<IStartupValidator>().Validate();
        Assert.Equal(
            "IdentityCorsPolicyProvider",
            provider.GetRequiredService<ICorsPolicyProvider>().GetType().Name
        );
    }
}
