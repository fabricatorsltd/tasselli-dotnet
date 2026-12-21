using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// A route handler takes these services as parameters. The request delegate
// generator reads an unregistered one from the request body, so mapping the
// routes refuses it.
public sealed class RouteServicesTests
{
    public static TheoryData<string, string> Services =>
        new()
        {
            { "MapTasselliSessions", "InteractiveSessionService" },
            { "MapTasselliSessions", "SessionHttpTransport" },
            { "MapTasselliClientCredentials", "CredentialService" },
            { "MapTasselliClientCredentials", "TimeProvider" },
            { "MapTasselliIdentity", "AuthenticationStateService" },
            { "MapTasselliIdentity", "InteractiveSessionService" },
            { "MapTasselliIdentity", "SessionHttpTransport" },
            { "MapTasselliIdentity", "PasswordCredentialService" },
            { "MapTasselliLogin", "SessionHttpTransport" },
            { "MapTasselliLogin", "LoginFlowService" },
            { "MapTasselliLogin", "PasswordCredentialService" },
            { "MapTasselliLogin", "EmailLinkLoginService" },
            { "MapTasselliPasswordRoutes", "PasswordCredentialService" },
            { "MapTasselliPasswordRoutes", "PasswordPolicyChecker" },
            { "MapTasselliPasswordRoutes", "SessionHttpTransport" },
            { "MapTasselliPasswordRoutes", "PasswordResetService" },
            { "MapTasselliImpersonation", "InteractiveSessionService" },
            { "MapTasselliImpersonation", "SessionHttpTransport" },
            { "MapTasselliSessionContext", "InteractiveSessionService" },
            { "MapTasselliSessionContext", "SessionAssertionIssuer" },
        };

    [Theory]
    [MemberData(nameof(Services))]
    public async Task MappingRefusesAMissingHandlerService(
        string method,
        string service
    )
    {
        await using LoginHost host = await LoginHost.PrepareAsync(options =>
            options.Impersonation.Enabled = true
        );
        await using (WebApplication complete = Build(host, null))
        {
            Map(complete, method);
        }
        await using WebApplication app = Build(host, service);
        Assert.Equal(
            $"{method} needs {service}, which is not registered.",
            Assert
                .Throws<InvalidOperationException>(() => Map(app, method))
                .Message
        );
    }

    private static WebApplication Build(LoginHost host, string? without)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Host.UseDefaultServiceProvider(options =>
            options.ValidateOnBuild = false
        );
        IServiceCollection services = builder.Services;
        host.AddServices(services);
        services.Configure<PasswordCredentialOptions>(options =>
            options.ResetEnabled = true
        );
        services
            .AddAuthentication()
            .AddTasselliCredentialBearer(options =>
            {
                options.Audience = "api";
                options.RateLimitPolicy = "token";
            });
        services.AddTasselliCredentials();
        services.AddSingleton<IEmailLinkLoginMailer>(new Unused());
        services.AddSingleton<IImpersonationAuthorizer>(new Unused());
        using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            string pem = key.ExportPkcs8PrivateKeyPem();
            services.AddTasselliSessionAssertions(options =>
                options.Keys = [new("k1", pem)]
            );
        }
        if (without is not null)
        {
            ServiceDescriptor[] removed =
            [
                .. services.Where(item => item.ServiceType.Name == without),
            ];
            Assert.NotEmpty(removed);
            foreach (ServiceDescriptor item in removed)
            {
                services.Remove(item);
            }
        }
        return builder.Build();
    }

    private static void Map(WebApplication app, string method) =>
        _ = method switch
        {
            "MapTasselliSessions" => (object)app.MapTasselliSessions(),
            "MapTasselliClientCredentials" =>
                app.MapTasselliClientCredentials(),
            "MapTasselliIdentity" => app.MapTasselliIdentity(),
            "MapTasselliLogin" => app.MapTasselliLogin(),
            "MapTasselliPasswordRoutes" => app.MapTasselliPasswordRoutes(),
            "MapTasselliImpersonation" => app.MapTasselliImpersonation(),
            "MapTasselliSessionContext" => app.MapTasselliSessionContext(),
            _ => throw new ArgumentOutOfRangeException(nameof(method)),
        };

    private sealed class Unused
        : IEmailLinkLoginMailer,
            IImpersonationAuthorizer
    {
        public Task SendAsync(
            EmailLoginLink link,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<ImpersonationGrant?> AuthorizeAsync(
            ImpersonationRequest request,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
