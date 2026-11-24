using System.Net;
using System.Security.Claims;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Fabricators.Foundation.Tests;

public sealed class ApiScopeAuthorizationTests
{
    [Fact]
    public async Task Requirement_succeeds_only_when_every_scope_is_present()
    {
        ApiScopeRequirement requirement = new(["read", "live"]);
        ClaimsPrincipal complete = Principal("read", "live");
        ClaimsPrincipal partial = Principal("read");
        ApiScopeAuthorizationHandler handler = new();
        AuthorizationHandlerContext success = new(
            [requirement],
            complete,
            null
        );
        AuthorizationHandlerContext failure = new([requirement], partial, null);

        await handler.HandleAsync(success);
        await handler.HandleAsync(failure);

        Assert.True(success.HasSucceeded);
        Assert.False(failure.HasSucceeded);
    }

    [Fact]
    public async Task Unauthenticated_identity_with_scope_is_rejected()
    {
        ApiScopeRequirement requirement = new(["read"]);
        ClaimsPrincipal principal = new(
            new ClaimsIdentity([new Claim(FabricatorsClaimTypes.Scope, "read")])
        );
        AuthorizationHandlerContext context = new(
            [requirement],
            principal,
            null
        );

        await new ApiScopeAuthorizationHandler().HandleAsync(context);

        Assert.False(context.HasSucceeded);
    }

    [Fact]
    public void Rate_limit_partition_never_trusts_a_raw_cloudflare_header()
    {
        DefaultHttpContext context = new();
        context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.1");
        context.Request.Headers["CF-Connecting-IP"] = "198.51.100.2";

        string direct = ApiKeyRateLimitPartition.ResolveClientKey(
            context,
            behindCloudflare: false
        );
        string proxied = ApiKeyRateLimitPartition.ResolveClientKey(
            context,
            behindCloudflare: true
        );
        context.User = Principal("read");
        context.User.AddIdentity(
            new ClaimsIdentity(
                [new Claim(FabricatorsClaimTypes.ConsumerId, "mirror")],
                "ApiKey"
            )
        );
        string authenticated = ApiKeyRateLimitPartition.ResolveClientKey(
            context,
            behindCloudflare: true
        );

        Assert.Equal("ip:192.0.2.1", direct);
        Assert.Equal("ip:192.0.2.1", proxied);
        Assert.Equal("consumer:mirror", authenticated);
    }

    [Fact]
    public void Rate_limit_partition_rejects_a_malformed_cloudflare_address()
    {
        DefaultHttpContext context = new();
        context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.1");
        context.Request.Headers["CF-Connecting-IP"] = "not-an-ip";

        string partition = ApiKeyRateLimitPartition.ResolveClientKey(
            context,
            behindCloudflare: true
        );

        Assert.Equal("ip:192.0.2.1", partition);
    }

    private static ClaimsPrincipal Principal(params string[] scopes) =>
        new(
            new ClaimsIdentity(
                scopes.Select(static scope => new Claim(
                    FabricatorsClaimTypes.Scope,
                    scope
                )),
                "ApiKey"
            )
        );
}
